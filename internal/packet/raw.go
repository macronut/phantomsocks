//go:build linux && rawsocket

package packet

import (
	"encoding/binary"
	"net"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

var rawHintMap = selectHints(
	"none",
	"https", "h2", "h3",
	"ipv4", "ipv6", "fakeip",
	"move", "strip", "fronting", "tls1.3",
	"ttl", "w-md5", "n-ack", "w-ack", "w-csum", "w-seq", "w-time", "oob",
	"tfo", "udp", "quic", "no-tcp", "delay",
	"reverse", "df", "sat", "rand", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "keep-alive", "synx2", "zero",
	"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
)

type rawBackend struct {
	baseBackend
}

var defaultBackend Backend = rawBackend{}

func (rawBackend) Name() string            { return "rawsocket" }
func (rawBackend) Hints() map[string]Hints { return rawHintMap }
func (rawBackend) SupportsInjection() bool { return true }

func (rawBackend) ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	tcpLayer := buildModifiedTCP(connInfo, hint, true)
	payload, options := applyTCPHints(tcpLayer, payload, hint)
	return sendRawIPTCP(connInfo.IP, tcpLayer, payload, hint, ttl, options, count)
}

func (rawBackend) SendUDPPacket(laddr, raddr *net.UDPAddr, payload []byte, ttl uint8) error {
	udpLayer := &layers.UDP{
		SrcPort: layers.UDPPort(laddr.Port),
		DstPort: layers.UDPPort(raddr.Port),
	}

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	var network string
	if laddr.IP.To4() != nil {
		ipLayer := &layers.IPv4{
			SrcIP:    laddr.IP,
			DstIP:    raddr.IP,
			TTL:      ttl,
			Protocol: layers.IPProtocolUDP,
		}
		network = "ip4:udp"

		udpLayer.SetNetworkLayerForChecksum(ipLayer)
		gopacket.SerializeLayers(buffer, options,
			udpLayer, gopacket.Payload(payload),
		)
	} else {
		ipLayer := &layers.IPv6{
			SrcIP:      laddr.IP,
			DstIP:      raddr.IP,
			HopLimit:   ttl,
			NextHeader: layers.IPProtocolUDP,
		}
		network = "ip6:udp"

		udpLayer.SetNetworkLayerForChecksum(ipLayer)
		gopacket.SerializeLayers(buffer, options,
			udpLayer, gopacket.Payload(payload),
		)
	}

	conn, err := net.DialIP(network,
		&net.IPAddr{IP: laddr.IP},
		&net.IPAddr{IP: raddr.IP},
	)
	if err != nil {
		return err
	}
	defer conn.Close()

	if ttl != 0 {
		rawConn, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		var sockErr error
		if err := rawConn.Control(func(rawFD uintptr) {
			fd := int(rawFD)
			if network == "ip6:udp" {
				sockErr = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, int(ttl))
			} else {
				sockErr = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, int(ttl))
			}
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return sockErr
		}
	}

	_, err = conn.Write(buffer.Bytes())
	return err
}

func (rawBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	timeout := time.Millisecond * time.Duration(cfg.Timeout)
	conn, err := DialWithOption(
		laddr, raddr,
		int(cfg.MaxTTL), int(cfg.MTU),
		cfg.TCPHint&TCPHintTFO != 0, cfg.TCPHint&TCPHintKeepAlive != 0,
		timeout,
	)
	if err != nil {
		return nil, nil, err
	}

	laddr = conn.LocalAddr().(*net.TCPAddr)
	rawConn, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		conn.Close()
		return nil, nil, err
	}

	var connInfo ConnectionInfo
	if raddr.IP.To4() == nil {
		connInfo.IP = &layers.IPv6{
			Version:      6,
			TrafficClass: 5,
			NextHeader:   6,
			HopLimit:     64,
			SrcIP:        laddr.IP,
			DstIP:        raddr.IP,
		}
	} else {
		connInfo.IP = &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      64,
			Protocol: 6,
			SrcIP:    laddr.IP,
			DstIP:    raddr.IP,
		}
	}

	connInfo.TCP.DstPort = layers.TCPPort(raddr.Port)
	connInfo.TCP.SrcPort = layers.TCPPort(laddr.Port)

	var sockErr error
	if err = rawConn.Control(func(rawFD uintptr) {
		fd := int(rawFD)

		timestamp, _ := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_TIMESTAMP)
		var optionData [8]byte
		binary.BigEndian.PutUint32(optionData[:], uint32(timestamp)-3600000)
		connInfo.TCP.Options = []layers.TCPOption{
			{
				OptionType:   layers.TCPOptionKindTimestamps,
				OptionLength: 8,
				OptionData:   optionData[:],
			},
		}

		if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_ON); sockErr != nil {
			return
		}
		defer unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF)

		if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, 2); sockErr != nil {
			return
		}

		var seq int
		if seq, sockErr = unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ); sockErr != nil {
			return
		}
		connInfo.TCP.Seq = uint32(seq) - 1

		if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, 1); sockErr != nil {
			return
		}

		var ack int
		if ack, sockErr = unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ); sockErr != nil {
			return
		}
		connInfo.TCP.Ack = uint32(ack)
	}); err != nil {
		conn.Close()
		return nil, nil, err
	}
	if sockErr != nil {
		conn.Close()
		return nil, nil, sockErr
	}
	connInfo.TCP.Window = 32767

	return conn, &connInfo, nil
}
