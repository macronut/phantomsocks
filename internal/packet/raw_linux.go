//go:build linux && rawsocket

package packet

import (
	"net"
	"time"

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
	"reverse", "ofo", "df", "sat", "rand", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "insecure", "keep-alive", "zero",
	"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
)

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
		connInfo.TCP.Options = []layers.TCPOption{
			makeStaleTimestampOption(uint32(timestamp), 0),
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
	connInfo.TCP.Window = defaultTCPWindow

	return conn, &connInfo, nil
}
