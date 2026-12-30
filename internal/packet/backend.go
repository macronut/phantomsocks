package packet

import (
	"errors"
	mathrand "math/rand/v2"
	"net"
	"time"
)

// ErrFastOpenFailed is returned when a TFO connection falls back to a normal 3-way handshake even after priming the cookie.
var ErrFastOpenFailed = errors.New("fastopen connect failed")

// PacketSender represents a tracked TCP connection capable of sending
// modified packets at a tracked sequence number.
// Both host packet backends (pcap, rawsocket, windivert) and userspace
// 6in4/6to4 tunnels implement this interface.
type PacketSender interface {
	Seq() uint32
	SetSeq(seq uint32)
	AddTCPSeq(delta uint32)
	SendModifiedPacket(payload []byte, tcpHint uint32, ttl uint8, count int) error
}

type backendSender struct {
	backend Backend
	info    *ConnectionInfo
}

// NewBackendSender wraps a Backend and ConnectionInfo as a unified PacketSender.
func NewBackendSender(backend Backend, info *ConnectionInfo) PacketSender {
	if backend == nil || info == nil {
		return nil
	}
	return &backendSender{backend: backend, info: info}
}

// RandomFlowLabel returns a uniformly random non-zero 20-bit IPv6 FlowLabel in [1, 0xFFFFF].
func RandomFlowLabel() uint32 {
	return mathrand.Uint32N(0xfffff) + 1
}

// RandomFlowLabelExcluding returns a uniformly random non-zero 20-bit IPv6 FlowLabel
// in [1, 0xFFFFF] guaranteed to differ from exclude.
func RandomFlowLabelExcluding(exclude uint32) uint32 {
	if exclude == 0 || exclude > 0xfffff {
		return RandomFlowLabel()
	}
	v := mathrand.Uint32N(0xffffe) + 1
	if v >= exclude {
		v++
	}
	return v
}

// RandomFlowLabelExcluding2 returns a uniformly random non-zero 20-bit IPv6 FlowLabel
// in [1, 0xFFFFF] guaranteed to differ from both exclude1 and exclude2.
func RandomFlowLabelExcluding2(exclude1, exclude2 uint32) uint32 {
	if exclude1 > 0xfffff {
		exclude1 = 0
	}
	if exclude2 > 0xfffff {
		exclude2 = 0
	}
	switch {
	case exclude1 == 0 && exclude2 == 0:
		return RandomFlowLabel()
	case exclude1 == 0:
		return RandomFlowLabelExcluding(exclude2)
	case exclude2 == 0 || exclude1 == exclude2:
		return RandomFlowLabelExcluding(exclude1)
	}
	lo, hi := exclude1, exclude2
	if lo > hi {
		lo, hi = hi, lo
	}
	v := mathrand.Uint32N(0xffffd) + 1
	if v >= lo {
		v++
	}
	if v >= hi {
		v++
	}
	return v
}

// SetIPv6FlowLabel overwrites the low 20-bit FlowLabel field of an IPv6 header in place
// while preserving Version and Traffic Class bits.
func SetIPv6FlowLabel(ipHdr []byte, flowLabel uint32) {
	if len(ipHdr) < 4 {
		return
	}
	ipHdr[1] = (ipHdr[1] & 0xf0) | byte((flowLabel>>16)&0x0f)
	ipHdr[2] = byte(flowLabel >> 8)
	ipHdr[3] = byte(flowLabel)
}

func (s *backendSender) Seq() uint32            { return s.info.Seq() }
func (s *backendSender) SetSeq(seq uint32)      { s.info.SetSeq(seq) }
func (s *backendSender) AddTCPSeq(delta uint32) { s.info.AddTCPSeq(delta) }
func (s *backendSender) SendModifiedPacket(payload []byte, tcpHint uint32, ttl uint8, count int) error {
	return s.backend.ModifyAndSendPacket(s.info, payload, tcpHint, ttl, count)
}

// Backend abstracts the active packet-capture / raw-injection implementation
// (user, pcap, rawsocket, or windivert).
type Backend interface {
	Name() string
	Hints() map[string]Hints
	SupportsInjection() bool
	SupportsTFOInjection() bool
	DefaultDevice() string
	StartMonitor(devices []string) bool
	DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error)
	ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, tcpHint uint32, ttl uint8, count int) error
	SendUDPPacket(laddr, raddr *net.UDPAddr, payload []byte, ttl uint8) error
	Redirect(dst string, toPort int, forward bool)
	RedirectDNS(handle func(qname string, request []byte) ([]byte, bool))
}

// baseBackend supplies default no-op implementations for optional backend capabilities.
type baseBackend struct{}

func (baseBackend) SupportsTFOInjection() bool                                    { return false }
func (baseBackend) DefaultDevice() string                                         { return "" }
func (baseBackend) StartMonitor(devices []string) bool                            { return false }
func (baseBackend) SendUDPPacket(*net.UDPAddr, *net.UDPAddr, []byte, uint8) error { return nil }
func (baseBackend) Redirect(dst string, toPort int, forward bool)                 {}
func (baseBackend) RedirectDNS(func(qname string, request []byte) ([]byte, bool)) {}

// Current returns the active compiled Backend implementation.
func Current() Backend {
	return defaultBackend
}

// EnsureFastOpen verifies that conn is in deferred TCP Fast Open state (not yet TCP_ESTABLISHED).
// When the first connection completed a normal 3-way handshake (state == 1) to prime the kernel's
// TFO cookie cache, EnsureFastOpen closes conn and reconnects once so the peer receives data in SYN.
func EnsureFastOpen(conn net.Conn, laddr, raddr *net.TCPAddr, ttl, mss int, keepalive bool, timeout time.Duration) (net.Conn, error) {
	state, err := GetTCPState(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}

	if state != tcpStateEstablished {
		return conn, nil
	}

	conn.Close()
	time.Sleep(50 * time.Millisecond)

	conn, err = DialWithOption(laddr, raddr, ttl, mss, true, keepalive, timeout)
	if err != nil {
		return nil, err
	}
	state, err = GetTCPState(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if state == tcpStateEstablished {
		conn.Close()
		return nil, ErrFastOpenFailed
	}
	return conn, nil
}
