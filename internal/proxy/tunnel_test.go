package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/quic"
	"github.com/macronut/phantomsocks/internal/resolver"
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
	mu           sync.Mutex
	dialedTCP    []netip.AddrPort
	dialedUDP    []netip.AddrPort
	tcpPeerConn  net.Conn
	udpPeerConn  net.Conn
	lastSender   *mockPacketSender
	tfoPayloads  [][]byte
	tfoSentLimit int
	tfoErr       error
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

func (m *mockTunnelEndpoint) DialTCPFastOpen(_ context.Context, addr netip.AddrPort, cfg packet.DialConfig, payload []byte) (net.Conn, int, packet.PacketSender, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialedTCP = append(m.dialedTCP, addr)
	m.tfoPayloads = append(m.tfoPayloads, append([]byte(nil), payload...))
	if m.tfoErr != nil {
		return nil, 0, nil, m.tfoErr
	}
	c1, c2 := net.Pipe()
	m.tcpPeerConn = c2
	sent := len(payload)
	if m.tfoSentLimit > 0 && sent > m.tfoSentLimit {
		sent = m.tfoSentLimit
	}
	var sender packet.PacketSender
	if cfg.TCPHint&packet.TCPHintFake != 0 {
		s := &mockPacketSender{seq: 5000}
		m.lastSender = s
		sender = s
	}
	return c1, sent, sender, nil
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

func TestDialTCPTunnelFastOpen(t *testing.T) {
	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	hostOffset := 22
	hostLen := len("example.com")

	t.Run("tfo full payload", func(t *testing.T) {
		ep := &mockTunnelEndpoint{}
		ob := &config.Outbound{
			Protocol: config.Protocol6in4,
			Tunnel:   ep,
			Hints: config.Hints{
				IP:  config.IPHintIPv6,
				TCP: config.TCPHintTFO,
			},
			Timeout: 5000,
		}
		conn, sender, err := DialTCP(ob, "2001:db8::1", 443, payload, hostOffset, hostLen)
		if err != nil {
			t.Fatalf("DialTCP TFO failed: %v", err)
		}
		defer conn.Close()
		if sender != nil {
			t.Fatalf("expected nil sender for pure TFO, got %v", sender)
		}
		if len(ep.tfoPayloads) != 1 || string(ep.tfoPayloads[0]) != string(payload) {
			t.Fatalf("tfoPayloads = %q, want %q", ep.tfoPayloads, payload)
		}
	})

	t.Run("tfo frag with ttl sender", func(t *testing.T) {
		ep := &mockTunnelEndpoint{}
		ob := &config.Outbound{
			Protocol: config.Protocol6to4,
			Tunnel:   ep,
			TTL:      3,
			Hints: config.Hints{
				IP:  config.IPHintIPv6,
				TCP: config.TCPHintTFO | config.TCPHintFrag | config.TCPHintTTL,
			},
			Timeout: 5000,
		}

		wantTFOLen := hostOffset + hostLen/2
		wantTail := payload[wantTFOLen:]
		tailCh := make(chan []byte, 1)
		go func() {
			for {
				ep.mu.Lock()
				peer := ep.tcpPeerConn
				ep.mu.Unlock()
				if peer != nil {
					buf := make([]byte, len(wantTail))
					_, _ = io.ReadFull(peer, buf)
					peer.Close()
					tailCh <- buf
					return
				}
			}
		}()

		conn, sender, err := DialTCP(ob, "2001:db8::1", 443, payload, hostOffset, hostLen)
		if err != nil {
			t.Fatalf("DialTCP TFO+frag+ttl failed: %v", err)
		}
		defer conn.Close()
		if sender == nil {
			t.Fatal("expected non-nil sender when TFO is combined with TTL")
		}
		if len(ep.tfoPayloads) != 1 || string(ep.tfoPayloads[0]) != string(payload[:wantTFOLen]) {
			t.Fatalf("tfoPayload = %q, want %q", ep.tfoPayloads, payload[:wantTFOLen])
		}
		if gotTail := <-tailCh; string(gotTail) != string(wantTail) {
			t.Fatalf("post-TFO tail = %q, want %q", gotTail, wantTail)
		}
		if wantSeq := uint32(5000 + len(wantTail)); sender.Seq() != wantSeq {
			t.Fatalf("sender.Seq() = %d, want %d", sender.Seq(), wantSeq)
		}
	})

	t.Run("tfo failure does not fall back", func(t *testing.T) {
		ep := &mockTunnelEndpoint{tfoErr: packet.ErrFastOpenFailed}
		ob := &config.Outbound{
			Protocol: config.Protocol6in4,
			Tunnel:   ep,
			Hints: config.Hints{
				IP:  config.IPHintIPv6,
				TCP: config.TCPHintTFO,
			},
			Timeout: 5000,
		}
		if _, _, err := DialTCP(ob, "2001:db8::1", 443, payload, hostOffset, hostLen); !errors.Is(err, packet.ErrFastOpenFailed) {
			t.Fatalf("DialTCP err = %v, want ErrFastOpenFailed", err)
		}
	})
}

func TestConnectIPAndHTTP3Outbounds(t *testing.T) {
	ep := &mockTunnelEndpoint{}
	ob := &config.Outbound{
		Protocol: config.ProtocolConnectIP,
		Tunnel:   ep,
		Hints: config.Hints{
			IP: config.IPHintIPv4 | config.IPHintIPv6,
		},
		Timeout: 5000,
	}

	// IPv4 TCP
	c4, sender4, err := DialTCP(ob, "198.51.100.10", 443, nil, 0, 0)
	if err != nil {
		t.Fatalf("DialTCP IPv4 through connect-ip failed: %v", err)
	}
	_ = c4.Close()
	if sender4 != nil {
		t.Fatalf("expected nil sender for connect-ip, got %v", sender4)
	}

	// IPv6 TCP
	c6, _, err := DialTCP(ob, "2001:db8:2::10", 443, nil, 0, 0)
	if err != nil {
		t.Fatalf("DialTCP IPv6 through connect-ip failed: %v", err)
	}
	_ = c6.Close()

	// IPv4 & IPv6 UDP
	u4, err := DialUDP(ob, "198.51.100.10", 53)
	if err != nil {
		t.Fatalf("DialUDP IPv4 through connect-ip failed: %v", err)
	}
	_ = u4.Close()
	u6, err := DialUDP(ob, "2001:db8:2::10", 53)
	if err != nil {
		t.Fatalf("DialUDP IPv6 through connect-ip failed: %v", err)
	}
	_ = u6.Close()

	if len(ep.dialedTCP) != 2 || ep.dialedTCP[0] != netip.MustParseAddrPort("198.51.100.10:443") || ep.dialedTCP[1] != netip.MustParseAddrPort("[2001:db8:2::10]:443") {
		t.Fatalf("unexpected connect-ip TCP dials: %v", ep.dialedTCP)
	}
	if len(ep.dialedUDP) != 2 || ep.dialedUDP[0] != netip.MustParseAddrPort("198.51.100.10:53") || ep.dialedUDP[1] != netip.MustParseAddrPort("[2001:db8:2::10]:53") {
		t.Fatalf("unexpected connect-ip UDP dials: %v", ep.dialedUDP)
	}

	// Respect IPv4-only hint filtering on connect-ip outbound.
	obV4Only := &config.Outbound{
		Protocol: config.ProtocolConnectIP,
		Tunnel:   ep,
		Hints:    config.Hints{IP: config.IPHintIPv4},
		Timeout:  5000,
	}
	if _, _, err := DialTCP(obV4Only, "2001:db8:2::10", 443, nil, 0, 0); err == nil {
		t.Fatal("expected IPv4-only connect-ip outbound to reject IPv6 destination")
	}
}

func TestDialViaDeviceOutboundReference(t *testing.T) {
	ep := &mockTunnelEndpoint{}
	base := &config.Outbound{
		Protocol: config.Protocol6in4,
		Device:   "eth0",
		Tunnel:   ep,
		Hints:    config.Hints{IP: config.IPHintIPv6},
		Timeout:  5000,
	}

	// 1. Derived direct outbound with TTL + tcp-frag sharing base.Tunnel.
	obTTL := &config.Outbound{
		Protocol:       config.ProtocolDirect,
		Device:         "@6in4",
		DeviceOutbound: base,
		TTL:            3,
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

	conn, sender, err := DialTCP(obTTL, "2001:db8:3::1", 443, payload, 22, len("example.com"))
	if err != nil {
		t.Fatalf("DialTCP via @6in4 failed: %v", err)
	}
	_ = conn.Close()
	if sender == nil || len(ep.lastSender.calls) != 2 || ep.lastSender.calls[0].ttl != 3 {
		t.Fatalf("expected TTL=3 injection via shared tunnel, sender=%v calls=%+v", sender, ep.lastSender.calls)
	}
	if got := <-done; string(got) != string(payload) {
		t.Fatalf("received payload = %q, want %q", got, payload)
	}

	// 2. Derived NAT64 outbound over @6in4 synthesizes IPv6 from IPv4 for both TCP and UDP.
	obNAT64 := &config.Outbound{
		Protocol:       config.ProtocolNAT64,
		Device:         "@6in4",
		DeviceOutbound: base,
		Address:        "64:ff9b::",
		Hints:          config.Hints{IP: config.IPHintIPv4},
		Timeout:        5000,
	}
	cNAT, _, err := DialTCP(obNAT64, "198.51.100.10", 443, nil, 0, 0)
	if err != nil {
		t.Fatalf("DialTCP NAT64 via @6in4 failed: %v", err)
	}
	_ = cNAT.Close()
	uNAT, err := DialUDP(obNAT64, "198.51.100.10", 53)
	if err != nil {
		t.Fatalf("DialUDP NAT64 via @6in4 failed: %v", err)
	}
	_ = uNAT.Close()

	wantNAT64TCP := netip.MustParseAddrPort("[64:ff9b::198.51.100.10]:443")
	wantNAT64UDP := netip.MustParseAddrPort("[64:ff9b::198.51.100.10]:53")
	if got := ep.dialedTCP[len(ep.dialedTCP)-1]; got != wantNAT64TCP {
		t.Fatalf("NAT64 TCP target = %s, want %s", got, wantNAT64TCP)
	}
	if got := ep.dialedUDP[len(ep.dialedUDP)-1]; got != wantNAT64UDP {
		t.Fatalf("NAT64 UDP target = %s, want %s", got, wantNAT64UDP)
	}

	// 3. Derived SOCKS5 outbound dialing its IPv6 proxy server through @6in4.
	obSOCKS := &config.Outbound{
		Protocol:       config.ProtocolSOCKS5,
		Device:         "@6in4",
		DeviceOutbound: base,
		Address:        "[2001:db8:9::1]:1080",
		Hints:          config.Hints{IP: config.IPHintIPv6},
		Timeout:        5000,
	}
	ep.mu.Lock()
	ep.tcpPeerConn = nil
	ep.mu.Unlock()

	proxyErr := make(chan error, 1)
	go func() {
		var peer net.Conn
		for peer == nil {
			ep.mu.Lock()
			peer = ep.tcpPeerConn
			ep.mu.Unlock()
		}
		defer peer.Close()
		var buf [64]byte
		if _, err := io.ReadFull(peer, buf[:3]); err != nil {
			proxyErr <- err
			return
		}
		if _, err := peer.Write([]byte{0x05, 0x00}); err != nil {
			proxyErr <- err
			return
		}
		// Read CONNECT request for "example.com":443
		n, err := peer.Read(buf[:])
		if err != nil || n < 7 || buf[0] != 0x05 || buf[1] != 0x01 {
			proxyErr <- errors.New("unexpected SOCKS5 CONNECT request")
			return
		}
		if _, err := peer.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			proxyErr <- err
			return
		}
		gotPayload := make([]byte, len("hello-via-socks"))
		if _, err := io.ReadFull(peer, gotPayload); err != nil {
			proxyErr <- err
			return
		}
		if string(gotPayload) != "hello-via-socks" {
			proxyErr <- errors.New("payload mismatch")
			return
		}
		proxyErr <- nil
	}()

	cSocks, _, err := DialTCP(obSOCKS, "example.com", 443, []byte("hello-via-socks"), 0, 0)
	if err != nil {
		t.Fatalf("DialTCP SOCKS5 via @6in4 failed: %v", err)
	}
	_ = cSocks.Close()
	if err := <-proxyErr; err != nil {
		t.Fatalf("mock SOCKS5 proxy over tunnel error: %v", err)
	}
	if got := ep.dialedTCP[len(ep.dialedTCP)-1]; got != netip.MustParseAddrPort("[2001:db8:9::1]:1080") {
		t.Fatalf("SOCKS5 dialed proxy = %s, want [2001:db8:9::1]:1080", got)
	}
}

func TestOuterConnectIPTransports(t *testing.T) {
	t.Cleanup(config.CloseOutbounds)

	config.ConfigureOutbounds([]config.OutboundConfig{
		{
			Name:     "6in4",
			Protocol: "6in4",
			Device:   "eth0",
			Address:  "203.0.113.26",
			MTU:      1280,
		},
		{
			Name:     "6in4-http",
			Protocol: "http",
			Device:   "@6in4",
			Address:  "[2001:db8:9::10]:8080",
		},
		{
			Name:     "6in4-socks4",
			Protocol: "socks4",
			Device:   "@6in4",
			Address:  "[2001:db8:9::11]:1080",
		},
		{
			Name:     "6in4-socks5",
			Protocol: "socks5",
			Device:   "@6in4",
			Address:  "[2001:db8:9::12]:1080",
		},
	})

	ep := &mockTunnelEndpoint{}
	base := config.GetOutboundByName("6in4")
	if base == nil {
		t.Fatal("expected 6in4 outbound")
	}
	base.Tunnel = ep

	waitTCPPeer := func() net.Conn {
		for {
			ep.mu.Lock()
			c := ep.tcpPeerConn
			ep.mu.Unlock()
			if c != nil {
				return c
			}
		}
	}
	waitUDPPeer := func() net.Conn {
		for {
			ep.mu.Lock()
			c := ep.udpPeerConn
			ep.mu.Unlock()
			if c != nil {
				return c
			}
		}
	}

	// 1. H2 outer TCP via @6in4-http (HTTP/1.1 CONNECT with remote domain resolution).
	t.Run("h2_over_http", func(t *testing.T) {
		ep.mu.Lock()
		ep.tcpPeerConn = nil
		ep.mu.Unlock()

		done := make(chan error, 1)
		go func() {
			peer := waitTCPPeer()
			defer peer.Close()
			buf := make([]byte, 256)
			n, err := peer.Read(buf)
			if err != nil {
				done <- err
				return
			}
			if !strings.HasPrefix(string(buf[:n]), "CONNECT masque.example.com:443 HTTP/1.1\r\n") {
				done <- fmt.Errorf("unexpected HTTP CONNECT: %q", string(buf[:n]))
				return
			}
			if _, err := peer.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
				done <- err
				return
			}
			echo := make([]byte, 4)
			if _, err := io.ReadFull(peer, echo); err != nil {
				done <- err
				return
			}
			if string(echo) != "ping" {
				done <- fmt.Errorf("got %q, want ping", string(echo))
				return
			}
			done <- nil
		}()

		c, err := resolver.OpenOuterTCPConn(context.Background(), "masque.example.com", 443, masque.OuterTCPConfig{
			Device: "@6in4-http",
		})
		if err != nil {
			t.Fatalf("OpenOuterTCPConn(@6in4-http): %v", err)
		}
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatalf("write over HTTP proxy conn: %v", err)
		}
		_ = c.Close()
		if err := <-done; err != nil {
			t.Fatalf("mock HTTP proxy: %v", err)
		}
	})

	// 2. H2 outer TCP via @6in4-socks4 (SOCKS4a remote domain resolution).
	t.Run("h2_over_socks4", func(t *testing.T) {
		ep.mu.Lock()
		ep.tcpPeerConn = nil
		ep.mu.Unlock()

		done := make(chan error, 1)
		go func() {
			peer := waitTCPPeer()
			defer peer.Close()
			buf := make([]byte, 256)
			n, err := peer.Read(buf)
			if err != nil {
				done <- err
				return
			}
			want := append([]byte{0x04, 0x01, 0x01, 0xbb, 0, 0, 0, 1, 0}, append([]byte("masque.example.com"), 0)...)
			if !bytes.Equal(buf[:n], want) {
				done <- fmt.Errorf("unexpected SOCKS4a request: %x", buf[:n])
				return
			}
			if _, err := peer.Write([]byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0}); err != nil {
				done <- err
				return
			}
			done <- nil
		}()

		c, err := resolver.OpenOuterTCPConn(context.Background(), "masque.example.com", 443, masque.OuterTCPConfig{
			Device: "@6in4-socks4",
		})
		if err != nil {
			t.Fatalf("OpenOuterTCPConn(@6in4-socks4): %v", err)
		}
		_ = c.Close()
		if err := <-done; err != nil {
			t.Fatalf("mock SOCKS4a proxy: %v", err)
		}
	})

	// 3. H2 outer TCP via @6in4-socks5 (SOCKS5 ATYP=0x03 remote domain resolution).
	t.Run("h2_over_socks5", func(t *testing.T) {
		ep.mu.Lock()
		ep.tcpPeerConn = nil
		ep.mu.Unlock()

		done := make(chan error, 1)
		go func() {
			peer := waitTCPPeer()
			defer peer.Close()
			var buf [256]byte
			if _, err := io.ReadFull(peer, buf[:3]); err != nil {
				done <- err
				return
			}
			if _, err := peer.Write([]byte{0x05, 0x00}); err != nil {
				done <- err
				return
			}
			n, err := peer.Read(buf[:])
			if err != nil {
				done <- err
				return
			}
			if n < 7 || buf[0] != 0x05 || buf[1] != 0x01 || buf[3] != 0x03 || string(buf[5:5+buf[4]]) != "masque.example.com" {
				done <- fmt.Errorf("unexpected SOCKS5 CONNECT: %x", buf[:n])
				return
			}
			if _, err := peer.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
				done <- err
				return
			}
			done <- nil
		}()

		c, err := resolver.OpenOuterTCPConn(context.Background(), "masque.example.com", 443, masque.OuterTCPConfig{
			Device: "@6in4-socks5",
		})
		if err != nil {
			t.Fatalf("OpenOuterTCPConn(@6in4-socks5): %v", err)
		}
		_ = c.Close()
		if err := <-done; err != nil {
			t.Fatalf("mock SOCKS5 proxy: %v", err)
		}
	})

	// 4. H3 outer QUIC via @6in4-socks5 (SOCKS5 UDP ASSOCIATE + ATYP=0x03, no double desync).
	t.Run("h3_over_socks5", func(t *testing.T) {
		ep.mu.Lock()
		ep.tcpPeerConn = nil
		ep.udpPeerConn = nil
		ep.mu.Unlock()

		relayIP := net.ParseIP("2001:db8:9::99").To16()
		ctrlDone := make(chan error, 1)
		stopCtrl := make(chan struct{})
		go func() {
			peer := waitTCPPeer()
			defer peer.Close()
			var buf [64]byte
			if _, err := io.ReadFull(peer, buf[:3]); err != nil {
				ctrlDone <- err
				return
			}
			if _, err := peer.Write([]byte{0x05, 0x00}); err != nil {
				ctrlDone <- err
				return
			}
			if _, err := io.ReadFull(peer, buf[:10]); err != nil {
				ctrlDone <- err
				return
			}
			if buf[0] != 0x05 || buf[1] != 0x03 {
				ctrlDone <- fmt.Errorf("expected SOCKS5 UDP ASSOCIATE, got %x", buf[:10])
				return
			}
			reply := make([]byte, 22)
			reply[0], reply[1], reply[3] = 0x05, 0x00, 0x04
			copy(reply[4:20], relayIP)
			binary.BigEndian.PutUint16(reply[20:22], 54321)
			if _, err := peer.Write(reply); err != nil {
				ctrlDone <- err
				return
			}
			// Per RFC 1928 §7, keep the SOCKS5 TCP control connection open
			// for the lifetime of the UDP association so SetDeadline on net.Pipe
			// does not observe a closed peer.
			<-stopCtrl
			ctrlDone <- nil
		}()

		udpDone := make(chan error, 1)
		go func() {
			upeer := waitUDPPeer()
			defer upeer.Close()
			buf := make([]byte, 256)
			n, err := upeer.Read(buf)
			if err != nil {
				udpDone <- err
				return
			}
			// Expect SOCKS5 UDP header with ATYP=0x03 "masque.example.com":443 + payload "quic-dgram"
			if n < 7 || buf[3] != 0x03 {
				udpDone <- fmt.Errorf("expected ATYP=0x03 SOCKS5 UDP header, got %x", buf[:n])
				return
			}
			hlen := int(buf[4])
			if string(buf[5:5+hlen]) != "masque.example.com" || binary.BigEndian.Uint16(buf[5+hlen:7+hlen]) != 443 {
				udpDone <- fmt.Errorf("unexpected SOCKS5 UDP target: %q", string(buf[5:5+hlen]))
				return
			}
			if string(buf[7+hlen:n]) != "quic-dgram" {
				udpDone <- fmt.Errorf("unexpected SOCKS5 UDP payload: %q", string(buf[7+hlen:n]))
				return
			}
			// Echo back with SOCKS5 UDP header
			resp := append(append([]byte(nil), buf[:7+hlen]...), []byte("quic-reply")...)
			if _, err := upeer.Write(resp); err != nil {
				udpDone <- err
				return
			}
			udpDone <- nil
		}()

		pconn, remoteAddr, err := resolver.OpenOuterQUICPacketConn(
			context.Background(),
			"masque.example.com",
			443,
			"@6in4-socks5",
			quic.WriteOptions{FakeTTL: 3},
			true,
		)
		if err != nil {
			close(stopCtrl)
			t.Fatalf("OpenOuterQUICPacketConn(@6in4-socks5): %v", err)
		}

		if _, err := pconn.WriteTo([]byte("quic-dgram"), remoteAddr); err != nil {
			_ = pconn.Close()
			close(stopCtrl)
			t.Fatalf("WriteTo over SOCKS5 UDP: %v", err)
		}
		replyBuf := make([]byte, 64)
		rn, from, err := pconn.ReadFrom(replyBuf)
		if err != nil {
			_ = pconn.Close()
			close(stopCtrl)
			t.Fatalf("ReadFrom over SOCKS5 UDP: %v", err)
		}
		if string(replyBuf[:rn]) != "quic-reply" || from.String() != remoteAddr.String() {
			_ = pconn.Close()
			close(stopCtrl)
			t.Fatalf("unexpected SOCKS5 UDP reply: %q from %v (want %v)", string(replyBuf[:rn]), from, remoteAddr)
		}
		_ = pconn.Close()
		close(stopCtrl)
		if err := <-ctrlDone; err != nil {
			t.Fatalf("SOCKS5 UDP control error: %v", err)
		}
		if err := <-udpDone; err != nil {
			t.Fatalf("SOCKS5 UDP relay error: %v", err)
		}
	})

	// 5. Direct H2 & H3 outer connections over @6in4.
	t.Run("h2_and_h3_over_6in4", func(t *testing.T) {
		ep.mu.Lock()
		ep.tcpPeerConn = nil
		ep.udpPeerConn = nil
		ep.mu.Unlock()

		c, err := resolver.OpenOuterTCPConn(context.Background(), "2001:db8:2::44", 443, masque.OuterTCPConfig{
			Device: "@6in4",
		})
		if err != nil {
			t.Fatalf("OpenOuterTCPConn(@6in4): %v", err)
		}
		_ = c.Close()
		if got := ep.dialedTCP[len(ep.dialedTCP)-1]; got != netip.MustParseAddrPort("[2001:db8:2::44]:443") {
			t.Fatalf("6in4 outer TCP = %s, want [2001:db8:2::44]:443", got)
		}

		pc, _, err := resolver.OpenOuterQUICPacketConn(context.Background(), "2001:db8:2::44", 443, "@6in4", quic.WriteOptions{}, false)
		if err != nil {
			t.Fatalf("OpenOuterQUICPacketConn(@6in4): %v", err)
		}
		_ = pc.Close()
		if got := ep.dialedUDP[len(ep.dialedUDP)-1]; got != netip.MustParseAddrPort("[2001:db8:2::44]:443") {
			t.Fatalf("6in4 outer UDP = %s, want [2001:db8:2::44]:443", got)
		}
	})
}
