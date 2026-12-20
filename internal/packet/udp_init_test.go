package packet

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/quic"
)

type mockTTLPacketConn struct {
	normal [][]byte
	ttlPkt [][]byte
	ttl    int
}

func (m *mockTTLPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (m *mockTTLPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	cp := append([]byte(nil), p...)
	m.normal = append(m.normal, cp)
	return len(p), nil
}
func (m *mockTTLPacketConn) WriteToWithTTL(_ net.Addr, datagrams [][]byte, ttl int) error {
	m.ttl = ttl
	for _, d := range datagrams {
		m.ttlPkt = append(m.ttlPkt, append([]byte(nil), d...))
	}
	return nil
}
func (m *mockTTLPacketConn) Close() error                     { return nil }
func (m *mockTTLPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (m *mockTTLPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *mockTTLPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockTTLPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestTTLAloneIsNoOp(t *testing.T) {
	opts := UDPOptions{Hints: UDPHintTTL, FakeTTL: 3}
	if opts.Enabled() {
		t.Fatal("expected udp-ttl alone to be disabled")
	}
	if pkts := BuildUDPInitPackets(opts); len(pkts) != 0 {
		t.Fatalf("expected no packets for udp-ttl alone, got %d", len(pkts))
	}
}

func TestBuildInitPackets(t *testing.T) {
	opts := UDPOptions{
		Hints: UDPHintInitZero | UDPHintInitQUIC | UDPHintInitDNS | UDPHintInitSTUN | UDPHintInitJunk,
		SNI:   "www.example.com",
	}
	pkts := BuildUDPInitPackets(opts)
	if len(pkts) < 4+minJunkCount || len(pkts) > 4+maxJunkCount {
		t.Fatalf("unexpected packet count: %d", len(pkts))
	}
	// Zero datagram
	if len(pkts[0]) < 8 || len(pkts[0]) > 1031 {
		t.Fatalf("unexpected zero packet size: %d", len(pkts[0]))
	}
	for i, b := range pkts[0] {
		if b != 0 {
			t.Fatalf("expected zero byte at %d, got %02x", i, b)
		}
	}
	pkts = pkts[1:]
	// QUIC Initial carries valid TLS 1.3 ClientHello with configured SNI
	if len(pkts[0]) < quic.MinimumInitialDatagramSize || !quic.IsInitialDatagram(pkts[0]) {
		t.Fatalf("first packet is not a valid QUIC Initial (len=%d)", len(pkts[0]))
	}
	if got := quic.GetSNI(pkts[0]); got != "www.example.com" {
		t.Fatalf("expected QUIC decoy SNI www.example.com, got %q", got)
	}
	// DNS Query encodes configured domain
	dns := pkts[1]
	if len(dns) < 12 || binary.BigEndian.Uint16(dns[2:4]) != 0x0100 || binary.BigEndian.Uint16(dns[4:6]) != 1 {
		t.Fatalf("second packet is not a valid DNS query: %x", dns)
	}
	wantQName := string([]byte{3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0})
	if got := string(dns[12 : 12+len(wantQName)]); got != wantQName {
		t.Fatalf("expected DNS qname %q, got %q", wantQName, got)
	}
	// STUN Binding Request
	stun := pkts[2]
	if len(stun) != 20 || binary.BigEndian.Uint16(stun[0:2]) != 0x0001 || binary.BigEndian.Uint16(stun[2:4]) != 0 || binary.BigEndian.Uint32(stun[4:8]) != 0x2112A442 {
		t.Fatalf("third packet is not a valid STUN Binding Request: %x", stun)
	}
	// Junk packets
	for i, p := range pkts[3:] {
		if len(p) < minJunkSize || len(p) > maxJunkSize {
			t.Fatalf("junk packet %d has unexpected size %d", i, len(p))
		}
	}
}

func TestSendInitPacketsToTTL(t *testing.T) {
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}

	c1 := &mockTTLPacketConn{}
	if err := SendUDPInitPacketsTo(c1, dst, UDPOptions{Hints: UDPHintInitSTUN | UDPHintInitDNS, SNI: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if len(c1.normal) != 2 || len(c1.ttlPkt) != 0 {
		t.Fatalf("expected normal writes, got normal=%d ttl=%d", len(c1.normal), len(c1.ttlPkt))
	}

	c2 := &mockTTLPacketConn{}
	if err := SendUDPInitPacketsTo(c2, dst, UDPOptions{Hints: UDPHintInitSTUN | UDPHintInitDNS | UDPHintTTL, FakeTTL: 4, SNI: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if len(c2.ttlPkt) != 2 || len(c2.normal) != 0 || c2.ttl != 4 {
		t.Fatalf("expected TTL writes with ttl=4, got normal=%d ttl=%d gotTTL=%d", len(c2.normal), len(c2.ttlPkt), c2.ttl)
	}
}

func TestRandomPaddingAndKeepaliveJitter(t *testing.T) {
	if got := RandomPaddingLen(0); got != 0 {
		t.Fatalf("expected 0 padding for maxRoom=0, got %d", got)
	}
	if got := RandomPaddingLen(10); got < 1 || got > 10 {
		t.Fatalf("expected padding in [1,10], got %d", got)
	}
	if got := JitteredKeepaliveSeconds(0); got != 0 {
		t.Fatalf("expected 0 keepalive for base=0, got %d", got)
	}
	for range 50 {
		got := JitteredKeepaliveSeconds(25)
		if got < 17 || got > 33 {
			t.Fatalf("jittered keepalive out of bounds: %d", got)
		}
	}
}

func TestDecoyIPLiterals(t *testing.T) {
	// Empty SNI disables DNS decoy and omits QUIC SNI
	if pkt := buildDNSQuery(""); pkt != nil {
		t.Fatalf("expected nil DNS decoy for empty target, got %x", pkt)
	}
	emptyPkts := BuildUDPInitPackets(UDPOptions{Hints: UDPHintInitQUIC | UDPHintInitDNS})
	if len(emptyPkts) != 1 || !quic.IsInitialDatagram(emptyPkts[0]) || quic.GetSNI(emptyPkts[0]) != "" {
		t.Fatalf("expected single QUIC Initial without SNI for empty target, got %d packets", len(emptyPkts))
	}

	// IPv4/IPv6: QUIC omits SNI, DNS decoy is skipped
	for _, ip := range []string{"198.51.100.10", "2001:db8::1"} {
		pkts := BuildUDPInitPackets(UDPOptions{
			Hints: UDPHintInitQUIC | UDPHintInitDNS,
			SNI:   ip,
		})
		if len(pkts) != 1 {
			t.Fatalf("expected only QUIC packet for IP %s, got %d", ip, len(pkts))
		}
		if !quic.IsInitialDatagram(pkts[0]) || quic.GetSNI(pkts[0]) != "" {
			t.Fatalf("expected valid QUIC Initial without SNI for IP %s, got sni=%q", ip, quic.GetSNI(pkts[0]))
		}
	}
}
