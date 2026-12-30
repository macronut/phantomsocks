package resolver

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	xquic "golang.org/x/net/quic"
)

func loadTestProfile(t *testing.T, outbounds []config.OutboundConfig, rules string) {
	t.Helper()
	prevProfile := config.DefaultProfile
	prevDefault := config.DefaultOutbound
	t.Cleanup(func() {
		config.DefaultProfile = prevProfile
		config.DefaultOutbound = prevDefault
	})

	config.DefaultProfile = new(config.Profile)
	config.ConfigureOutbounds(outbounds)
	path := filepath.Join(t.TempDir(), "rules.conf")
	if err := os.WriteFile(path, []byte(rules), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.LoadProfile(path); err != nil {
		t.Fatal(err)
	}
}

func TestMatchDNSQUICOutbound(t *testing.T) {
	loadTestProfile(t, []config.OutboundConfig{
		{Name: "default", DNS: "udp://127.0.0.1:53"},
		{Name: "doq-domain", DNS: "udp://127.0.0.1:53", Hint: "quic-frag,quic-bogus"},
		{Name: "doq-ip", DNS: "udp://127.0.0.1:53", Hint: "quic-frag,quic-ack"},
		{Name: "doq-single-ip", DNS: "udp://127.0.0.1:53", Hint: "quic-frag"},
	}, `
[doq-domain]
dns.example.com

[doq-ip]
203.0.113.0/24

[doq-single-ip]
192.0.2.88
`)

	defOb := config.GetOutboundByName("default")
	domainOb := config.GetOutboundByName("doq-domain")
	ipOb := config.GetOutboundByName("doq-ip")
	singleIPOb := config.GetOutboundByName("doq-single-ip")

	if got := matchDNSOutbound("dns.example.com:853", "dns.example.com", net.IPv4(192, 0, 2, 1)); got != domainOb {
		t.Fatalf("hostname match = %p, want %p", got, domainOb)
	}
	if got := matchDNSOutbound("203.0.113.53:853", "203.0.113.53", net.IPv4(203, 0, 113, 53)); got != ipOb {
		t.Fatalf("CIDR IP match = %p, want %p", got, ipOb)
	}
	if got := matchDNSOutbound("192.0.2.88:853", "192.0.2.88", net.IPv4(192, 0, 2, 88)); got != singleIPOb {
		t.Fatalf("single IP match = %p, want %p", got, singleIPOb)
	}
	if got := matchDNSOutbound("192.0.2.53:853", "dns.example.com", net.IPv4(192, 0, 2, 53)); got != domainOb {
		t.Fatalf("IP+domain SNI match = %p, want %p", got, domainOb)
	}
	if got := matchDNSOutbound("unmatched.example:853", "unmatched.example", net.IPv4(203, 0, 113, 9)); got != ipOb {
		t.Fatalf("resolved IP fallback match = %p, want %p", got, ipOb)
	}
	if got := matchDNSOutbound("unmatched.example:853", "unmatched.example", net.IPv4(198, 51, 100, 9)); got != defOb {
		t.Fatalf("default fallback match = %p, want %p", got, defOb)
	}
}

func TestPreferDNSHTTP3(t *testing.T) {
	loadTestProfile(t, []config.OutboundConfig{
		{Name: "default", DNS: "udp://127.0.0.1:53"},
		{Name: "h3-domain", DNS: "udp://127.0.0.1:53", Hint: "h3"},
		{Name: "h3-cidr", DNS: "udp://127.0.0.1:53", Hint: "h3,quic-frag"},
		{Name: "h3-single", DNS: "udp://127.0.0.1:53", Hint: "h3"},
		{Name: "h2-only", DNS: "udp://127.0.0.1:53", Hint: "h2"},
	}, `
[h3-domain]
doh3.example.com

[h3-cidr]
203.0.113.0/24

[h3-single]
192.0.2.99

[h2-only]
doh2.example.com
`)

	if !preferDNSHTTP3("doh3.example.com:443", "doh3.example.com") {
		t.Fatal("expected doh3.example.com to prefer HTTP/3")
	}
	if !preferDNSHTTP3("203.0.113.53:443", "203.0.113.53") {
		t.Fatal("expected CIDR IP to prefer HTTP/3")
	}
	if !preferDNSHTTP3("192.0.2.99:443", "192.0.2.99") {
		t.Fatal("expected single IP to prefer HTTP/3")
	}
	if !preferDNSHTTP3("198.51.100.1:443", "doh3.example.com") {
		t.Fatal("expected IP with h3 domain SNI to prefer HTTP/3")
	}
	if preferDNSHTTP3("doh2.example.com:443", "doh2.example.com") {
		t.Fatal("expected h2-only domain not to prefer HTTP/3")
	}
	if preferDNSHTTP3("other.example.com:443", "other.example.com") {
		t.Fatal("expected default non-h3 domain not to prefer HTTP/3")
	}
}

type countingPacketConn struct {
	net.PacketConn
	initialCount *atomic.Int32
}

func (c *countingPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err == nil && n > 5 && b[0]&0x80 != 0 && (b[0]&0x30)>>4 == 0 {
		c.initialCount.Add(1)
	}
	return n, addr, err
}

func TestDoQWithOutboundQUICInitialFrag(t *testing.T) {
	loadTestProfile(t, []config.OutboundConfig{
		{Name: "default", DNS: "udp://127.0.0.1:53"},
		{Name: "doq-frag", DNS: "udp://127.0.0.1:53", Hint: "quic-frag"},
	}, `
[doq-frag]
example.com
`)

	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	srvTLS := certSrv.TLS.Clone()
	srvTLS.NextProtos = []string{"doq"}
	roots := x509.NewCertPool()
	roots.AddCert(certSrv.Certificate())
	certSrv.Close()

	rawPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var initialDatagrams atomic.Int32
	ep, err := xquic.NewEndpoint(&countingPacketConn{PacketConn: rawPC, initialCount: &initialDatagrams}, &xquic.Config{
		TLSConfig: srvTLS,
	})
	if err != nil {
		rawPC.Close()
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ep.Accept(context.Background())
			if err != nil {
				return
			}
			wg.Go(func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					var lenBuf [2]byte
					if _, err := stream.Read(lenBuf[:]); err != nil {
						stream.CloseRead()
						_ = stream.CloseWrite()
						return
					}
					n := int(binary.BigEndian.Uint16(lenBuf[:]))
					req := make([]byte, n)
					for off := 0; off < n; {
						r, err := stream.Read(req[off:])
						if err != nil {
							stream.CloseRead()
							_ = stream.CloseWrite()
							return
						}
						off += r
					}
					resp := dns.BuildServfail(req)
					frame := make([]byte, len(resp)+2)
					binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
					copy(frame[2:], resp)
					_, _ = stream.Write(frame)
					_ = stream.CloseWrite()
					stream.CloseRead()
				}
			})
		}
	})
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = ep.Close(ctx)
		wg.Wait()
	})

	up, err := dns.NewUpstreamWithParams(dns.UpstreamParams{
		Name:    "doq-frag",
		Address: "quic://" + ep.LocalAddr().String(),
		Domain:  "example.com",
		Hint:    "insecure",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()

	req := dns.PackRequest("www.example.com", 1, 0x6666, "", 0)
	resp, err := up.Lookup(req, dnsDialers)
	t.Logf("server saw %d Initial datagrams", initialDatagrams.Load())
	if err != nil {
		t.Fatalf("DoQ lookup with QUIC Initial frag failed: %v", err)
	}
	if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != 0x6666 {
		t.Fatalf("unexpected DoQ response: %x", resp)
	}
	if got := initialDatagrams.Load(); got < 2 {
		t.Fatalf("expected fragmented QUIC Initial (>=2 datagrams), server received %d", got)
	}
}

func TestNSLookupExpiredNODATAUsesFallback(t *testing.T) {
	origCache := dns.Cache
	dns.CacheMutex.Lock()
	dns.Cache = make(map[string]*dns.Records)
	dns.CacheMutex.Unlock()
	t.Cleanup(func() {
		dns.CacheMutex.Lock()
		dns.Cache = origCache
		dns.CacheMutex.Unlock()
	})

	// Start a local UDP DNS server returning NODATA (ANCOUNT=0).
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			resp[2] |= 0x80 // QR=1
			resp[6], resp[7] = 0, 0
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	const domain = "nodata-fallback.example"
	stale := &dns.Records{
		IPv4Hint: &dns.RecordAddresses{
			TTL:       time.Now().Unix() - 10,
			Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.99")},
		},
	}
	dns.StoreCache(domain, stale)

	fallbackIP := net.IPv4(203, 0, 113, 7)
	up, err := dns.NewUpstreamWithParams(dns.UpstreamParams{
		Name:     "test",
		Protocol: "udp",
		Address:  pc.LocalAddr().String(),
		Fallback: fallbackIP.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ob := &config.Outbound{DNS: up, Hints: config.Hints{IP: config.IPHintIPv4}}
	_, addrs := NSLookup(ob, domain, 1)
	if len(addrs) != 1 || !addrs[0].Equal(fallbackIP) {
		t.Fatalf("expected fallback IP %v after expired NODATA refresh, got %v", fallbackIP, addrs)
	}
}

func TestServerOptionsDedupKeyDistinct(t *testing.T) {
	u1, err := dns.NewUpstreamWithParams(dns.UpstreamParams{
		Name:     "u1",
		Protocol: "udp",
		Address:  "127.0.0.1:5353",
		ECS:      "1.2.3.0/24",
	})
	if err != nil {
		t.Fatal(err)
	}
	u2, err := dns.NewUpstreamWithParams(dns.UpstreamParams{
		Name:     "u2",
		Protocol: "udp",
		Address:  "127.0.0.1:5353",
		ECS:      "5.6.7.0/24",
	})
	if err != nil {
		t.Fatal(err)
	}
	if u1.Options.DedupKey() == u2.Options.DedupKey() {
		t.Fatal("expected distinct DedupKey for different ECS params")
	}
}

func TestNegativeCacheHasFiniteTTL(t *testing.T) {
	origCache := dns.Cache
	dns.CacheMutex.Lock()
	dns.Cache = make(map[string]*dns.Records)
	dns.CacheMutex.Unlock()
	t.Cleanup(func() {
		dns.CacheMutex.Lock()
		dns.Cache = origCache
		dns.CacheMutex.Unlock()
	})

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			resp[2] |= 0x80
			resp[6], resp[7] = 0, 0
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	up, err := dns.NewUpstreamWithParams(dns.UpstreamParams{
		Name:     "neg-test",
		Protocol: "udp",
		Address:  pc.LocalAddr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ob := &config.Outbound{DNS: up, Hints: config.Hints{IP: config.IPHintIPv4}}
	const domain = "neg-ttl.example"
	_, addrs := NSLookup(ob, domain, 1)
	if len(addrs) != 0 {
		t.Fatalf("expected empty NODATA result, got %v", addrs)
	}

	rec := dns.LoadCache(domain)
	if rec == nil || rec.IPv4Hint == nil {
		t.Fatal("expected cached NODATA record")
	}
	now := time.Now().Unix()
	if rec.IPv4Hint.TTL <= now || rec.IPv4Hint.TTL > now+negativeCacheTTL+5 {
		t.Fatalf("expected finite negative cache TTL around now+%d, got %d (now=%d)", negativeCacheTTL, rec.IPv4Hint.TTL, now)
	}
}
