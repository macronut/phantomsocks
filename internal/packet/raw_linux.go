//go:build linux && rawsocket

package packet

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

const (
	linuxTCPRecvQueue       = 1
	linuxTCPSendQueue       = 2
	linuxTCPIOptTimestamps  = 1 << 0
	linuxDefaultMaxSegBytes = 1220
)

func init() {
	rawHintMap["rand-flow"] = allHints["rand-flow"]
}

func linuxDisableTCPRepair(fd int) {
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF_NO_WP); errors.Is(err, unix.EINVAL) {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF)
	}
}

func buildLinuxRandFlowIPv6Segment(
	localTCP, remoteTCP *net.TCPAddr,
	seq, ack uint32,
	hasTS bool,
	tsVal uint32,
	hopLimit uint8,
	flowLabel uint32,
	payload []byte,
) ([]byte, error) {
	if hopLimit == 0 {
		hopLimit = 64
	}
	if flowLabel == 0 {
		flowLabel = RandomFlowLabel()
	}
	ip6 := &layers.IPv6{
		Version:    6,
		FlowLabel:  flowLabel,
		NextHeader: layers.IPProtocolTCP,
		HopLimit:   hopLimit,
		SrcIP:      localTCP.IP,
		DstIP:      remoteTCP.IP,
	}
	tcpLayer := &layers.TCP{
		SrcPort:    layers.TCPPort(localTCP.Port),
		DstPort:    layers.TCPPort(remoteTCP.Port),
		Seq:        seq,
		Ack:        ack,
		DataOffset: 5,
		ACK:        true,
		PSH:        true,
		Window:     defaultTCPWindow,
	}
	if hasTS {
		var optData [8]byte
		binary.BigEndian.PutUint32(optData[:4], tsVal)
		tcpLayer.Options = []layers.TCPOption{
			{
				OptionType:   layers.TCPOptionKindTimestamps,
				OptionLength: 8,
				OptionData:   optData[:],
			},
		}
	}
	tcpLayer.SetNetworkLayerForChecksum(ip6)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}
	if err := gopacket.SerializeLayers(buf, opts, ip6, tcpLayer, gopacket.Payload(payload)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// linuxRandFlowConn intercepts IPv6 Write calls whose TCP sequence number falls
// inside a tracked TLS Hello range, queues the payload into TCP_SEND_QUEUE under
// TCP_REPAIR without transmitting, and sends each MSS-sized segment over an
// IPV6_HDRINCL raw socket with a fresh random non-zero FlowLabel.
type linuxRandFlowConn struct {
	*net.TCPConn
	mu        sync.Mutex
	localTCP  *net.TCPAddr
	remoteTCP *net.TCPAddr
	maxTTL    uint8
	tracker   RandFlowTracker
}

func (c *linuxRandFlowConn) Unwrap() net.Conn {
	return c.TCPConn
}

func (c *linuxRandFlowConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.tracker.IsEmpty() {
		return c.TCPConn.Write(p)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.tracker.IsEmpty() {
		return c.TCPConn.Write(p)
	}

	rawConn, err := c.TCPConn.SyscallConn()
	if err != nil {
		return 0, err
	}

	var (
		curSeq  uint32
		curAck  uint32
		curTS   uint32
		hasTS   bool
		sndMSS  int
		inRange bool
		queued  int
		sockErr error
	)
	if err := rawConn.Control(func(rawFD uintptr) {
		fd := int(rawFD)

		if info, err := unix.GetsockoptTCPInfo(fd, unix.SOL_TCP, unix.TCP_INFO); err == nil {
			hasTS = info.Options&linuxTCPIOptTimestamps != 0
			sndMSS = int(info.Snd_mss)
		}
		if hasTS {
			if ts, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_TIMESTAMP); err == nil {
				curTS = uint32(ts)
			}
		}

		if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_ON); sockErr != nil {
			return
		}
		defer linuxDisableTCPRepair(fd)

		if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, linuxTCPSendQueue); sockErr != nil {
			return
		}
		rawSeq, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ)
		if err != nil {
			sockErr = err
			return
		}
		curSeq = uint32(rawSeq)
		c.tracker.PruneBefore(curSeq)
		if !c.tracker.Contains(curSeq) {
			return
		}
		inRange = true

		if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, linuxTCPRecvQueue); sockErr != nil {
			return
		}
		rawAck, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ)
		if err != nil {
			sockErr = err
			return
		}
		curAck = uint32(rawAck)

		if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, linuxTCPSendQueue); sockErr != nil {
			return
		}
		for queued < len(p) {
			n, sendErr := unix.SendmsgN(fd, p[queued:], nil, nil, unix.MSG_DONTWAIT)
			if sendErr == unix.EINTR {
				continue
			}
			if sendErr != nil {
				sockErr = sendErr
				return
			}
			if n == 0 {
				sockErr = errors.New("short TCP_REPAIR send queue write")
				return
			}
			queued += n
		}
	}); err != nil {
		return 0, err
	}
	if sockErr != nil && queued == 0 {
		return 0, sockErr
	}
	if !inRange {
		return c.TCPConn.Write(p)
	}

	maxSeg := sndMSS
	if maxSeg <= 0 {
		maxSeg = linuxDefaultMaxSegBytes
	}

	zone := c.remoteTCP.Zone
	if zone == "" {
		zone = c.localTCP.Zone
	}
	for off := 0; off < queued; off += maxSeg {
		end := min(off+maxSeg, queued)
		rawPkt, err := buildLinuxRandFlowIPv6Segment(
			c.localTCP, c.remoteTCP,
			curSeq+uint32(off), curAck,
			hasTS, curTS,
			c.maxTTL, c.tracker.NextFlowLabel(), p[off:end],
		)
		if err != nil {
			return queued, err
		}
		if err := sendRawIPv6HeaderPacket(unix.IPPROTO_TCP, c.remoteTCP.IP, zone, rawPkt); err != nil {
			return queued, err
		}
	}
	c.tracker.PruneBefore(curSeq + uint32(queued))
	return queued, sockErr
}

func (rawBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	conn, info, err := dialRawConnInfo(laddr, raddr, cfg, func(conn net.Conn, _, _ *net.TCPAddr) (uint32, uint32, uint16, []layers.TCPOption, error) {
		rawConn, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			return 0, 0, 0, nil, err
		}

		var (
			seq     uint32
			ack     uint32
			opts    []layers.TCPOption
			sockErr error
		)
		if err = rawConn.Control(func(rawFD uintptr) {
			fd := int(rawFD)

			timestamp, _ := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_TIMESTAMP)
			opts = []layers.TCPOption{
				makeStaleTimestampOption(uint32(timestamp), 0),
			}

			if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_ON); sockErr != nil {
				return
			}
			defer linuxDisableTCPRepair(fd)

			if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, linuxTCPSendQueue); sockErr != nil {
				return
			}

			var rawSeq int
			if rawSeq, sockErr = unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ); sockErr != nil {
				return
			}
			seq = uint32(rawSeq) - 1

			if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, linuxTCPRecvQueue); sockErr != nil {
				return
			}

			var rawAck int
			if rawAck, sockErr = unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ); sockErr != nil {
				return
			}
			ack = uint32(rawAck)
		}); err != nil {
			return 0, 0, 0, nil, err
		}
		if sockErr != nil {
			return 0, 0, 0, nil, sockErr
		}

		return seq, ack, defaultTCPWindow, opts, nil
	})
	if err != nil {
		return nil, nil, err
	}

	if cfg.TCPHint&TCPHintRandFlow != 0 && raddr != nil && raddr.IP != nil && raddr.IP.To4() == nil {
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			localTCP, _ := tcpConn.LocalAddr().(*net.TCPAddr)
			remoteTCP := raddr
			if rt, ok := tcpConn.RemoteAddr().(*net.TCPAddr); ok && rt != nil && rt.IP != nil {
				remoteTCP = rt
			}
			if localTCP != nil && localTCP.IP != nil {
				rc := &linuxRandFlowConn{
					TCPConn:   tcpConn,
					localTCP:  localTCP,
					remoteTCP: remoteTCP,
					maxTTL:    cfg.MaxTTL,
				}
				info.onRandFlow = rc.tracker.Add
				return rc, info, nil
			}
		}
	}

	return conn, info, nil
}
