//go:build (linux && rawsocket) || ((darwin || freebsd) && rawsocket && !bpf)

package packet

import (
	"errors"
	"net"
	"runtime"
	"time"

	"github.com/google/gopacket/layers"
)

var rawHintMap = selectHints(
	"none",
	"https", "h2", "h3",
	"ipv4", "ipv6", "fakeip",
	"move", "strip", "fronting", "tls1.3",
	"ttl", "tcp-ttl", "w-md5", "tcp-badopt", "ipv6-ah", "ipv6-destopt", "ipv6-padn", "n-ack", "w-ack", "w-csum", "w-seq", "w-time", "oob",
	"tfo", "udp", "quic", "no-tcp", "delay", "race",
	"reverse", "ofo", "df", "sat", "rand", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "insecure", "tls-bad-fake", "keep-alive", "udp-init-zero",
	"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
)

func (rawBackend) Name() string { return "rawsocket" }

func scaledTCPWindow(rcvWnd uint32, rcvScale uint8) uint16 {
	if rcvWnd == 0 {
		return defaultTCPWindow
	}
	scaled := rcvWnd >> min(rcvScale, 14)
	if scaled == 0 {
		return defaultTCPWindow
	}
	return uint16(min(scaled, 0xffff))
}

func dialRawConnInfo(
	laddr, raddr *net.TCPAddr,
	cfg DialConfig,
	inspect func(conn net.Conn, localTCP, remoteTCP *net.TCPAddr) (seq, ack uint32, window uint16, opts []layers.TCPOption, err error),
) (net.Conn, *ConnectionInfo, error) {
	timeout := time.Millisecond * time.Duration(cfg.Timeout)
	var (
		conn net.Conn
		err  error
	)
	if cfg.TCPHint&TCPHintTFO == 0 {
		var extraControl func(int)
		if raddr != nil && raddr.IP != nil && raddr.IP.To4() == nil {
			// Skip disabling IPV6_AUTOFLOWLABEL only on Linux pure rand-flow (no extra injected
			// fake packets that must match SYN's FlowLabel, since rawsocket does not capture SYN).
			if !(runtime.GOOS == "linux" && cfg.TCPHint&TCPHintRandFlow != 0 && cfg.TCPHint&TCPHintFake == 0) {
				extraControl = disableIPv6AutoFlowLabel
			}
		}
		conn, err = dialUnixWithOption(
			laddr, raddr,
			int(cfg.MaxTTL), int(cfg.MTU),
			cfg.TCPHint&TCPHintKeepAlive != 0,
			timeout,
			extraControl,
		)
	} else {
		conn, err = DialWithOption(
			laddr, raddr,
			int(cfg.MaxTTL), int(cfg.MTU),
			true, cfg.TCPHint&TCPHintKeepAlive != 0,
			timeout,
		)
	}
	if err != nil {
		return nil, nil, err
	}

	localTCP, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || localTCP == nil || localTCP.IP == nil {
		conn.Close()
		return nil, nil, errors.New("unexpected local TCP address")
	}
	remoteTCP := raddr
	if rt, ok := conn.RemoteAddr().(*net.TCPAddr); ok && rt != nil && rt.IP != nil {
		remoteTCP = rt
	}

	seq, ack, window, opts, err := inspect(conn, localTCP, remoteTCP)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}

	hopLimit := uint8(64)
	if cfg.MaxTTL > 0 {
		hopLimit = cfg.MaxTTL
	}
	var connInfo ConnectionInfo
	if remoteTCP.IP.To4() == nil {
		connInfo.IP = &layers.IPv6{
			Version:    6,
			NextHeader: 6,
			HopLimit:   hopLimit,
			SrcIP:      localTCP.IP,
			DstIP:      remoteTCP.IP,
		}
	} else {
		connInfo.IP = &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      hopLimit,
			Protocol: 6,
			SrcIP:    localTCP.IP,
			DstIP:    remoteTCP.IP,
		}
	}

	connInfo.TCP.SrcPort = layers.TCPPort(localTCP.Port)
	connInfo.TCP.DstPort = layers.TCPPort(remoteTCP.Port)
	connInfo.TCP.Seq = seq
	connInfo.TCP.Ack = ack
	connInfo.TCP.Window = window
	connInfo.TCP.Options = opts

	return conn, &connInfo, nil
}
