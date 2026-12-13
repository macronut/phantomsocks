//go:build quicgo

package resolver

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/quic-go/quic-go/http3"
)

func TestDoH3WithOutboundH3AndQUICInitialDesync(t *testing.T) {
	loadTestProfile(t, []config.OutboundConfig{
		{Name: "default", DNS: "udp://127.0.0.1:53"},
		{Name: "doh3-desync", DNS: "udp://127.0.0.1:53", Hint: "h3,quic-frag"},
	}, `
[doh3-desync]
example.com
`)

	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	srvTLS := certSrv.TLS.Clone()
	certSrv.Close()

	var protoMajor atomic.Int32
	var initialDatagrams atomic.Int32

	rawPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{
		TLSConfig: srvTLS,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			protoMajor.Store(int32(r.ProtoMajor))
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(dns.BuildServfail(body))
		}),
	}
	go func() {
		_ = srv.Serve(&countingPacketConn{PacketConn: rawPC, initialCount: &initialDatagrams})
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = rawPC.Close()
	})

	// Normal https:// upstream with no h3 hint on DNS itself; h3 + quic-frag come from the matched rule for example.com.
	up, err := dns.NewUpstreamWithParams(dns.UpstreamParams{
		Name:    "doh-h3-rule",
		Address: "https://" + rawPC.LocalAddr().String() + "/dns-query",
		Domain:  "example.com",
		Hint:    "insecure",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()

	req := dns.PackRequest("www.example.com", 1, 0x8888, "", 0)
	resp, err := up.Lookup(req, dnsDialers)
	if err != nil {
		t.Fatalf("DoH3 lookup with rule-matched h3+quic-frag failed: %v", err)
	}
	if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != 0x8888 {
		t.Fatalf("unexpected DoH3 response: %x", resp)
	}
	if got := protoMajor.Load(); got != 3 {
		t.Fatalf("expected HTTP/3 (ProtoMajor=3), got %d", got)
	}
	if got := initialDatagrams.Load(); got < 2 {
		t.Fatalf("expected fragmented QUIC Initial (>=2 datagrams), server received %d", got)
	}
}

func TestDoH3Over6in4Tunnel(t *testing.T) {
	cert := newTestTunnelCert(t, "dns6.example.com")
	serverIP := netip.MustParseAddr("2001:db8::53")
	localIP := netip.MustParseAddr("2001:db8::2")

	var protoMajor atomic.Int32
	var initialDatagrams atomic.Int32

	h3Hub := newMemPacketHub(&net.UDPAddr{IP: serverIP.AsSlice(), Port: 443})
	t.Cleanup(func() { h3Hub.Close() })

	srv := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			protoMajor.Store(int32(r.ProtoMajor))
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(dns.BuildServfail(body))
		}),
	}
	go func() {
		_ = srv.Serve(&countingPacketConn{PacketConn: h3Hub, initialCount: &initialDatagrams})
	}()
	t.Cleanup(func() { _ = srv.Close() })

	mockTun := &mockDNS6in4Tunnel{
		localIP: localIP,
		udpHubs: map[uint16]*memPacketHub{443: h3Hub},
	}

	loadTestProfile(t, []config.OutboundConfig{
		{Name: "default", DNS: "udp://127.0.0.1:53"},
		{Name: "he-6in4", Protocol: "6in4", Hint: "h3,quic-frag"},
	}, `
[he-6in4]
2001:db8::/32
`)
	ob := config.GetOutboundByName("he-6in4")
	ob.Tunnel = mockTun

	up, err := dns.NewUpstream("tun-doh3", "", "https://[2001:db8::53]/dns-query?domain=dns6.example.com&hint=insecure")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()

	req := dns.PackRequest("www.example.com", 1, 0x9999, "", 0)
	resp, err := up.Lookup(req, dnsDialers)
	if err != nil {
		t.Fatalf("DoH3 over 6in4 tunnel failed: %v", err)
	}
	if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != 0x9999 {
		t.Fatalf("unexpected DoH3 response: %x", resp)
	}
	if got := protoMajor.Load(); got != 3 {
		t.Fatalf("expected HTTP/3 (ProtoMajor=3), got %d", got)
	}
	if got := initialDatagrams.Load(); got < 2 {
		t.Fatalf("expected fragmented QUIC Initial (>=2 datagrams), got %d", got)
	}
	if mockTun.udpCalls.Load() != 1 {
		t.Fatalf("expected 1 tunnel DialUDP call, got %d", mockTun.udpCalls.Load())
	}
}
