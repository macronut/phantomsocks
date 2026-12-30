package resolver

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"testing"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/packet"
)

type mockDualStackConnectIPTunnel struct {
	dialedUDP []netip.AddrPort
	dialedTCP []netip.AddrPort
}

func (m *mockDualStackConnectIPTunnel) DialTCP(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
	m.dialedTCP = append(m.dialedTCP, addr)
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (m *mockDualStackConnectIPTunnel) DialTCPWithSender(ctx context.Context, addr netip.AddrPort, _ packet.DialConfig) (net.Conn, packet.PacketSender, error) {
	c, err := m.DialTCP(ctx, addr)
	return c, nil, err
}

func (m *mockDualStackConnectIPTunnel) DialTCPFastOpen(context.Context, netip.AddrPort, packet.DialConfig, []byte) (net.Conn, int, packet.PacketSender, error) {
	return nil, 0, nil, packet.ErrFastOpenFailed
}

func (m *mockDualStackConnectIPTunnel) DialUDP(addr netip.AddrPort) (net.Conn, error) {
	m.dialedUDP = append(m.dialedUDP, addr)
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (m *mockDualStackConnectIPTunnel) LocalAddr() netip.Addr {
	return netip.MustParseAddr("10.200.0.2")
}
func (m *mockDualStackConnectIPTunnel) Close() error { return nil }

func TestConnectIPAndHTTP3Resolver(t *testing.T) {
	if masque.DefaultPacketConnOpener == nil {
		t.Fatal("expected internal/resolver init() to register masque.DefaultPacketConnOpener")
	}
	if masque.DefaultStreamConnOpener == nil {
		t.Fatal("expected internal/resolver init() to register masque.DefaultStreamConnOpener")
	}

	loadTestProfile(t, []config.OutboundConfig{
		{Name: "default", DNS: "udp://127.0.0.1:53"},
		{Name: "cip", Protocol: "connect-ip", Address: "https://masque.example.com/.well-known/masque/ip/*/*/"},
		{Name: "h3", Protocol: "http", Address: "proxy.example.com:443", Hint: "h3,udp"},
		{Name: "h2", Protocol: "http", Address: "proxy.example.com:443", Hint: "h2,udp"},
	}, `
[cip]
dual.example.com=198.51.100.10,2001:db8:2::10
198.51.100.53
2001:db8:2::53

[h3]
198.51.100.54

[h2]
198.51.100.55
`)

	ob := config.GetOutboundByName("cip")
	mockTun := &mockDualStackConnectIPTunnel{}
	ob.Tunnel = mockTun

	// GetRemoteAddresses resolves target host (not proxy address) for ProtocolConnectIP.
	addrs, err := GetRemoteAddresses(ob, "dual.example.com", 443)
	if err != nil {
		t.Fatalf("GetRemoteAddresses(connect-ip): %v", err)
	}
	if len(addrs) == 0 {
		t.Fatal("expected resolved addresses for dual.example.com")
	}

	// DNS over connect-ip supports both IPv4 and IPv6 upstream DNS servers.
	ctx := context.Background()
	c4, err := dialDNSUDP(ctx, "198.51.100.53:53")
	if err != nil {
		t.Fatalf("dialDNSUDP IPv4 via connect-ip: %v", err)
	}
	_ = c4.Close()

	c6, err := dialDNSUDP(ctx, "[2001:db8:2::53]:53")
	if err != nil {
		t.Fatalf("dialDNSUDP IPv6 via connect-ip: %v", err)
	}
	_ = c6.Close()

	s4, err := dialDNSStream(ctx, "198.51.100.53:853", "dns4.example.com")
	if err != nil {
		t.Fatalf("dialDNSStream IPv4 via connect-ip: %v", err)
	}
	_ = s4.Close()

	s6, err := dialDNSStream(ctx, "[2001:db8:2::53]:853", "dns6.example.com")
	if err != nil {
		t.Fatalf("dialDNSStream IPv6 via connect-ip: %v", err)
	}
	_ = s6.Close()

	if len(mockTun.dialedUDP) != 2 || mockTun.dialedUDP[0] != netip.MustParseAddrPort("198.51.100.53:53") || mockTun.dialedUDP[1] != netip.MustParseAddrPort("[2001:db8:2::53]:53") {
		t.Fatalf("unexpected connect-ip DNS UDP dials: %v", mockTun.dialedUDP)
	}
	if len(mockTun.dialedTCP) != 2 || mockTun.dialedTCP[0] != netip.MustParseAddrPort("198.51.100.53:853") || mockTun.dialedTCP[1] != netip.MustParseAddrPort("[2001:db8:2::53]:853") {
		t.Fatalf("unexpected connect-ip DNS TCP dials: %v", mockTun.dialedTCP)
	}

	// DNS over HTTP/3 proxy routes UDP through UDPDialer (RFC 9298 CONNECT-UDP).
	prevUDPDialer := UDPDialer
	t.Cleanup(func() { UDPDialer = prevUDPDialer })
	var gotH3Host string
	var gotH3Port int
	UDPDialer = func(ob *config.Outbound, host string, port int) (net.Conn, error) {
		gotH3Host, gotH3Port = host, port
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	h3UDP, err := dialDNSUDP(ctx, "198.51.100.54:53")
	if err != nil {
		t.Fatalf("dialDNSUDP via http3: %v", err)
	}
	_ = h3UDP.Close()
	if gotH3Host != "198.51.100.54" || gotH3Port != 53 {
		t.Fatalf("http3 DNS UDP dialed (%q, %d), want (198.51.100.54, 53)", gotH3Host, gotH3Port)
	}

	h2UDP, err := dialDNSUDP(ctx, "198.51.100.55:53")
	if err != nil {
		t.Fatalf("dialDNSUDP via http2: %v", err)
	}
	_ = h2UDP.Close()
	if gotH3Host != "198.51.100.55" || gotH3Port != 53 {
		t.Fatalf("http2 DNS UDP dialed (%q, %d), want (198.51.100.55, 53)", gotH3Host, gotH3Port)
	}

	// Verify NSLookup honors IPv4-only hint on connect-ip outbound.
	obV4 := &config.Outbound{
		Protocol: config.ProtocolConnectIP,
		Hints:    config.Hints{IP: config.IPHintIPv4},
	}
	dns.StoreCache("v4only.example.com", &dns.Records{
		IPv4Hint: &dns.RecordAddresses{TTL: dns.PermanentTTL, Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.20")}},
		IPv6Hint: &dns.RecordAddresses{TTL: dns.PermanentTTL, Addresses: []netip.Addr{netip.MustParseAddr("2001:db8:2::20")}},
	})
	_, ips := NSLookup(obV4, "v4only.example.com", 0)
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("198.51.100.20")) {
		t.Fatalf("NSLookup IPv4-only connect-ip = %v, want [198.51.100.20]", ips)
	}
}

func TestOpenOuterTCPConnWithHintsAndCache(t *testing.T) {
	loadTestProfile(t, []config.OutboundConfig{
		{Name: "default", DNS: "udp://127.0.0.1:53"},
		{Name: "cip-h2", Protocol: "connect-ip", Address: "masque.example.com:443", Hint: "h2,ttl,tcp-frag,tls-frag"},
	}, `
[cip-h2]
masque.example.com=198.51.100.2
`)

	prevTCPDialer := TCPDialer
	t.Cleanup(func() { TCPDialer = prevTCPDialer })

	var (
		gotOb      *config.Outbound
		gotHost    string
		gotPort    int
		gotPayload []byte
		gotOffset  int
		gotLength  int
	)
	TCPDialer = func(outbound *config.Outbound, host string, port int, payload []byte, offset, length int) (net.Conn, error) {
		gotOb = outbound
		gotHost = host
		gotPort = port
		gotPayload = append([]byte(nil), payload...)
		gotOffset = offset
		gotLength = length
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	rawConn, err := OpenOuterTCPConn(context.Background(), "masque.example.com", 443, masque.OuterTCPConfig{
		TTL:     5,
		TCPHint: config.TCPHintTTL | config.TCPHintFrag,
		TLSHint: config.TLSHintFrag,
	})
	if err != nil {
		t.Fatalf("OpenOuterTCPConn: %v", err)
	}
	defer rawConn.Close()

	// Trigger the deferred dial by starting a TLS ClientHello write.
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         "masque.example.com",
		NextProtos:         []string{"h2"},
		InsecureSkipVerify: true,
	})
	_ = tlsConn.Handshake()

	if gotOb == nil {
		t.Fatal("expected TCPDialer to be invoked for outer H2 connect-ip connection")
	}
	if gotOb.Protocol != config.ProtocolDirect {
		t.Fatalf("outer dial outbound protocol = %d, want ProtocolDirect (must not recurse into connect-ip)", gotOb.Protocol)
	}
	if gotHost != "198.51.100.2" || gotPort != 443 {
		t.Fatalf("outer TCPDialer target = (%q, %d), want (198.51.100.2, 443)", gotHost, gotPort)
	}
	if gotOb.TTL != 5 || gotOb.Hints.TCP != (config.TCPHintTTL|config.TCPHintFrag) || gotOb.Hints.TLS != config.TLSHintFrag {
		t.Fatalf("unexpected outer outbound params: TTL=%d TCP=%#x TLS=%#x", gotOb.TTL, gotOb.Hints.TCP, gotOb.Hints.TLS)
	}
	if len(gotPayload) < 10 || gotPayload[0] != 0x16 || gotOffset <= 0 || gotLength <= 0 {
		t.Fatalf("expected fragmented TLS ClientHello payload with SNI metadata, got len=%d offset=%d length=%d", len(gotPayload), gotOffset, gotLength)
	}
}
