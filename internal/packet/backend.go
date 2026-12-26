package packet

import (
	"errors"
	mathrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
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

// FlowLabelRandomizer is optionally implemented by PacketSender backends that
// randomize the IPv6 FlowLabel of real outbound TCP payload packets whose
// sequence number falls inside [startSeq, startSeq+length).
type FlowLabelRandomizer interface {
	AddRandFlowRange(startSeq, length uint32)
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

type seqRange struct {
	start uint32
	end   uint32
}

// RandFlowTracker records bounded TCP sequence ranges for per-packet IPv6 FlowLabel randomization.
type RandFlowTracker struct {
	mu       sync.Mutex
	ranges   []seqRange
	count    atomic.Int32
	lastFlow uint32
}

// NextFlowLabel returns a random non-zero FlowLabel guaranteed to differ from
// the previous FlowLabel issued by this tracker.
func (t *RandFlowTracker) NextFlowLabel() uint32 {
	t.mu.Lock()
	fl := RandomFlowLabelExcluding(t.lastFlow)
	t.lastFlow = fl
	t.mu.Unlock()
	return fl
}

const maxRandFlowRanges = 64

// IsEmpty reports whether no sequence ranges are currently tracked.
func (t *RandFlowTracker) IsEmpty() bool {
	return t.count.Load() == 0
}

// Add registers [startSeq, startSeq+length) for real-packet FlowLabel randomization.
func (t *RandFlowTracker) Add(startSeq, length uint32) {
	if length == 0 {
		return
	}
	t.mu.Lock()
	if len(t.ranges) >= maxRandFlowRanges {
		copy(t.ranges, t.ranges[1:])
		t.ranges[len(t.ranges)-1] = seqRange{start: startSeq, end: startSeq + length}
	} else {
		t.ranges = append(t.ranges, seqRange{start: startSeq, end: startSeq + length})
		t.count.Store(int32(len(t.ranges)))
	}
	t.mu.Unlock()
}

// Contains reports whether seq falls inside any tracked [start, end) range using modular arithmetic.
func (t *RandFlowTracker) Contains(seq uint32) bool {
	if t.count.Load() == 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range t.ranges {
		if int32(seq-r.start) >= 0 && int32(r.end-seq) > 0 {
			return true
		}
	}
	return false
}

// PruneBefore removes tracked ranges whose end sequence number is <= seq.
func (t *RandFlowTracker) PruneBefore(seq uint32) {
	if t.count.Load() == 0 {
		return
	}
	t.mu.Lock()
	n := 0
	for _, r := range t.ranges {
		if int32(seq-r.end) < 0 {
			t.ranges[n] = r
			n++
		}
	}
	t.ranges = t.ranges[:n]
	t.count.Store(int32(n))
	t.mu.Unlock()
}

func (s *backendSender) Seq() uint32            { return s.info.Seq() }
func (s *backendSender) SetSeq(seq uint32)      { s.info.SetSeq(seq) }
func (s *backendSender) AddTCPSeq(delta uint32) { s.info.AddTCPSeq(delta) }
func (s *backendSender) AddRandFlowRange(startSeq, length uint32) {
	s.info.addRandFlowRange(startSeq, length)
}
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
