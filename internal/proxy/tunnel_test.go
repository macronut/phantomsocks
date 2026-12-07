package proxy

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/packet"
)

type mockPacketSender struct {
	mu    sync.Mutex
	seq   uint32
	calls []magicSendCall
}

func (s *mockPacketSender) Seq() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq
}

func (s *mockPacketSender) SetSeq(seq uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq = seq
}

func (s *mockPacketSender) AddTCPSeq(delta uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq += delta
}

func (s *mockPacketSender) SendModifiedPacket(payload []byte, tcpHint uint32, ttl uint8, count int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, magicSendCall{
		seq:     s.seq,
		payload: append([]byte(nil), payload...),
		hint:    tcpHint,
		ttl:     ttl,
		count:   count,
	})
	return nil
}

type mockTunnelEndpoint struct {
	mu          sync.Mutex
	dialedTCP   []netip.AddrPort
	dialedUDP   []netip.AddrPort
	tcpPeerConn net.Conn
	udpPeerConn net.Conn
	lastSender  *mockPacketSender
}

func (m *mockTunnelEndpoint) DialTCP(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialedTCP = append(m.dialedTCP, addr)
	c1, c2 := net.Pipe()
	m.tcpPeerConn = c2
	return c1, nil
}

func (m *mockTunnelEndpoint) DialTCPWithSender(_ context.Context, addr netip.AddrPort, _ packet.DialConfig) (net.Conn, packet.PacketSender, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialedTCP = append(m.dialedTCP, addr)
	c1, c2 := net.Pipe()
	m.tcpPeerConn = c2
	sender := &mockPacketSender{seq: 5000}
	m.lastSender = sender
	return c1, sender, nil
}

func (m *mockTunnelEndpoint) DialUDP(addr netip.AddrPort) (net.Conn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialedUDP = append(m.dialedUDP, addr)
	c1, c2 := net.Pipe()
	m.udpPeerConn = c2
	return c1, nil
}

func (m *mockTunnelEndpoint) LocalAddr() netip.Addr {
	return netip.MustParseAddr("2001:db8:1::2")
}

func (m *mockTunnelEndpoint) Close() error { return nil }

func TestDialTCPAndUDPOverTunnel(t *testing.T) {
	ep := &mockTunnelEndpoint{}
	ob := &config.Outbound{
		Protocol: config.Protocol6in4,
		Tunnel:   ep,
		Hints: config.Hints{
			IP:  config.IPHintIPv6,
			TCP: config.TCPHintFrag,
		},
		Timeout: 5000,
	}

	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	done := make(chan []byte, 1)
	go func() {
		for {
			ep.mu.Lock()
			peer := ep.tcpPeerConn
			ep.mu.Unlock()
			if peer != nil {
				buf := make([]byte, len(payload))
				_, _ = io.ReadFull(peer, buf)
				peer.Close()
				done <- buf
				return
			}
		}
	}()

	conn, sender, err := DialTCP(ob, "2001:db8::1", 443, payload, 22, len("example.com"))
	if err != nil {
		t.Fatalf("DialTCP over tunnel failed: %v", err)
	}
	defer conn.Close()
	if sender != nil {
		t.Fatalf("expected nil PacketSender when TCPHintFake is not set, got %v", sender)
	}

	got := <-done
	if string(got) != string(payload) {
		t.Fatalf("received payload = %q, want %q", got, payload)
	}
	if len(ep.dialedTCP) != 1 || ep.dialedTCP[0] != netip.MustParseAddrPort("[2001:db8::1]:443") {
		t.Fatalf("unexpected dialedTCP = %v", ep.dialedTCP)
	}

	// Reject IPv4 literal targets on an IPv6-only tunnel.
	if _, _, err := DialTCP(ob, "1.2.3.4", 443, nil, 0, 0); err == nil {
		t.Fatal("expected error when dialing IPv4 target over 6in4 tunnel")
	}

	// DialUDP over tunnel.
	uconn, err := DialUDP(ob, "2001:db8::2", 53)
	if err != nil {
		t.Fatalf("DialUDP over tunnel failed: %v", err)
	}
	uconn.Close()
	if len(ep.dialedUDP) != 1 || ep.dialedUDP[0] != netip.MustParseAddrPort("[2001:db8::2]:53") {
		t.Fatalf("unexpected dialedUDP = %v", ep.dialedUDP)
	}
}

func TestDialTCPTunnelInjection(t *testing.T) {
	ep := &mockTunnelEndpoint{}
	ob := &config.Outbound{
		Protocol: config.Protocol6in4,
		Tunnel:   ep,
		TTL:      3,
		Hints: config.Hints{
			IP:  config.IPHintIPv6,
			TCP: config.TCPHintTTL | config.TCPHintFrag,
		},
		Timeout: 5000,
	}

	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	done := make(chan []byte, 1)
	go func() {
		for {
			ep.mu.Lock()
			peer := ep.tcpPeerConn
			ep.mu.Unlock()
			if peer != nil {
				buf := make([]byte, len(payload))
				_, _ = io.ReadFull(peer, buf)
				peer.Close()
				done <- buf
				return
			}
		}
	}()

	conn, sender, err := DialTCP(ob, "2001:db8::1", 443, payload, 22, len("example.com"))
	if err != nil {
		t.Fatalf("DialTCP tunnel injection failed: %v", err)
	}
	defer conn.Close()
	if sender == nil {
		t.Fatal("expected non-nil PacketSender when TCPHintTTL is set on tunnel outbound")
	}

	got := <-done
	if string(got) != string(payload) {
		t.Fatalf("received payload = %q, want %q", got, payload)
	}
	if len(ep.lastSender.calls) != 2 {
		t.Fatalf("SendModifiedPacket calls = %d, want 2", len(ep.lastSender.calls))
	}
	if ep.lastSender.calls[0].ttl != 3 || ep.lastSender.calls[0].hint&config.TCPHintTTL == 0 {
		t.Fatalf("unexpected fake packet call: %+v", ep.lastSender.calls[0])
	}
	if wantSeq := uint32(5000 + len(payload)); sender.Seq() != wantSeq {
		t.Fatalf("sender.Seq() = %d, want %d", sender.Seq(), wantSeq)
	}
}
