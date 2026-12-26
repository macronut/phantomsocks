//go:build !pcap && !(windows && windivert) && !((linux || darwin || freebsd) && rawsocket) && !((linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf)

package packet

import (
	"net"
	"runtime"
	"time"
)

var userHintMap = func() map[string]Hints {
	names := []string{
		"none",
		"https", "h2", "h3",
		"ipv4", "ipv6", "fakeip",
		"move", "strip", "fronting", "tls1.3",
		"tfo", "oob", "ttl", "tcp-ttl",
		"udp", "quic", "no-tcp", "delay",
		"tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "insecure", "keep-alive",
		"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
	}
	if runtime.GOOS == "linux" {
		names = append(names, "rand-flow")
	}
	return selectHints(names...)
}()

// ConnectionInfo is an empty placeholder in standard (non-injection) builds.
type ConnectionInfo struct{}

// TFOInjected always returns false in standard builds.
func (info *ConnectionInfo) TFOInjected() bool { return false }

// Seq returns 0 in standard builds.
func (info *ConnectionInfo) Seq() uint32 { return 0 }

// SetSeq is a no-op in standard builds.
func (info *ConnectionInfo) SetSeq(seq uint32) {}

// AddTCPSeq is a no-op in standard builds.
func (info *ConnectionInfo) AddTCPSeq(delta uint32) {}

func (info *ConnectionInfo) addRandFlowRange(startSeq, length uint32) {}

type userBackend struct {
	baseBackend
}

var defaultBackend Backend = userBackend{}

func (userBackend) Name() string            { return "user" }
func (userBackend) Hints() map[string]Hints { return userHintMap }
func (userBackend) SupportsInjection() bool { return false }

func (userBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	timeout := time.Millisecond * time.Duration(cfg.Timeout)
	conn, err := DialUserspace(
		laddr, raddr,
		int(cfg.MaxTTL), int(cfg.MTU),
		cfg.TCPHint&TCPHintTFO != 0, cfg.TCPHint&TCPHintKeepAlive != 0, cfg.TCPHint&TCPHintRandFlow != 0,
		timeout,
	)
	return conn, nil, err
}

func (userBackend) ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, tcpHint uint32, ttl uint8, count int) error {
	return nil
}
