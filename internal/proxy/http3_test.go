//go:build quicgo

package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/quic"
)

func TestParseHTTP3ProxyAddressAndExpandConnectUDP(t *testing.T) {
	host, port, auth, tmpl, err := parseHTTPProxyAddress("proxy.example.com:8443")
	if err != nil {
		t.Fatalf("parseHTTPProxyAddress shorthand: %v", err)
	}
	if host != "proxy.example.com" || port != 8443 || auth != "proxy.example.com:8443" || tmpl != defaultConnectUDPTemplate {
		t.Fatalf("got (%q, %d, %q, %q)", host, port, auth, tmpl)
	}

	u4, err := expandConnectUDPURI(auth, tmpl, "198.51.100.10", 53)
	if err != nil {
		t.Fatalf("expandConnectUDPURI v4: %v", err)
	}
	if u4.RequestURI() != "/.well-known/masque/udp/198.51.100.10/53/" {
		t.Fatalf("v4 RequestURI = %q", u4.RequestURI())
	}

	// RFC 9298 Section 3: IPv6 colons MUST be percent-encoded (%3A).
	u6, err := expandConnectUDPURI(auth, tmpl, "2001:db8::1", 443)
	if err != nil {
		t.Fatalf("expandConnectUDPURI v6: %v", err)
	}
	if u6.RequestURI() != "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/" {
		t.Fatalf("v6 RequestURI = %q", u6.RequestURI())
	}

	_, _, customAuth, customTmpl, err := parseHTTPProxyAddress("https://proxy.example.com/masque?h={target_host}&p={target_port}")
	if err != nil {
		t.Fatalf("parseHTTPProxyAddress custom: %v", err)
	}
	uCustom, err := expandConnectUDPURI(customAuth, customTmpl, "example.com", 443)
	if err != nil {
		t.Fatalf("expandConnectUDPURI custom: %v", err)
	}
	if uCustom.RequestURI() != "/masque?h=example.com&p=443" {
		t.Fatalf("custom RequestURI = %q", uCustom.RequestURI())
	}

	for _, bad := range []string{
		"",
		"http://proxy.example.com/",
		"https://proxy.example.com/udp/{target_host}/",
		"https://proxy.example.com/udp/{target_host}/{unknown}/",
		"https://proxy.example.com/custom-without-vars",
	} {
		if _, _, _, _, err := parseHTTPProxyAddress(bad); err == nil {
			t.Fatalf("parseHTTPProxyAddress(%q) succeeded, want error", bad)
		}
	}
}

type http3MemPacket struct {
	data []byte
	from net.Addr
}

type http3MemUDPHub struct {
	serverAddr *net.UDPAddr
	serverCh   chan http3MemPacket

	mu         sync.Mutex
	clients    map[string]chan http3MemPacket
	nextPort   int
	closed     bool
	closeCh    chan struct{}
	initialCnt *atomic.Int32
}

func newHTTP3MemUDPHub(serverAddr *net.UDPAddr, initialCnt *atomic.Int32) *http3MemUDPHub {
	return &http3MemUDPHub{
		serverAddr: serverAddr,
		serverCh:   make(chan http3MemPacket, 512),
		clients:    make(map[string]chan http3MemPacket),
		nextPort:   42000,
		closeCh:    make(chan struct{}),
		initialCnt: initialCnt,
	}
}

func (h *http3MemUDPHub) openClient() *http3MemUDPClient {
	h.mu.Lock()
	port := h.nextPort
	h.nextPort++
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	ch := make(chan http3MemPacket, 512)
	h.clients[addr.String()] = ch
	h.mu.Unlock()
	return &http3MemUDPClient{hub: h, local: addr, rx: ch, closeCh: make(chan struct{})}
}

func (h *http3MemUDPHub) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-h.closeCh:
		return 0, nil, net.ErrClosed
	case pkt := <-h.serverCh:
		return copy(p, pkt.data), pkt.from, nil
	}
}

func (h *http3MemUDPHub) WriteTo(p []byte, addr net.Addr) (int, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return 0, net.ErrClosed
	}
	ch := h.clients[addr.String()]
	h.mu.Unlock()
	if ch == nil {
		return len(p), nil
	}
	select {
	case ch <- http3MemPacket{data: bytes.Clone(p), from: h.serverAddr}:
	default:
	}
	return len(p), nil
}

func (h *http3MemUDPHub) Close() error {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		close(h.closeCh)
	}
	h.mu.Unlock()
	return nil
}

func (h *http3MemUDPHub) LocalAddr() net.Addr              { return h.serverAddr }
func (h *http3MemUDPHub) SetDeadline(time.Time) error      { return nil }
func (h *http3MemUDPHub) SetReadDeadline(time.Time) error  { return nil }
func (h *http3MemUDPHub) SetWriteDeadline(time.Time) error { return nil }

type http3MemUDPClient struct {
	hub     *http3MemUDPHub
	local   *net.UDPAddr
	rx      chan http3MemPacket
	once    sync.Once
	closeCh chan struct{}
}

func (c *http3MemUDPClient) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closeCh:
		return 0, nil, net.ErrClosed
	case <-c.hub.closeCh:
		return 0, nil, net.ErrClosed
	case pkt := <-c.rx:
		return copy(p, pkt.data), pkt.from, nil
	}
}

func (c *http3MemUDPClient) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.hub.closeCh:
		return 0, net.ErrClosed
	default:
	}
	if c.hub.initialCnt != nil && quic.IsInitialDatagram(p) {
		c.hub.initialCnt.Add(1)
	}
	select {
	case c.hub.serverCh <- http3MemPacket{data: bytes.Clone(p), from: c.local}:
	default:
	}
	return len(p), nil
}

func (c *http3MemUDPClient) Close() error {
	c.once.Do(func() {
		close(c.closeCh)
		c.hub.mu.Lock()
		delete(c.hub.clients, c.local.String())
		c.hub.mu.Unlock()
	})
	return nil
}

func (c *http3MemUDPClient) LocalAddr() net.Addr              { return c.local }
func (c *http3MemUDPClient) SetDeadline(time.Time) error      { return nil }
func (c *http3MemUDPClient) SetReadDeadline(time.Time) error  { return nil }
func (c *http3MemUDPClient) SetWriteDeadline(time.Time) error { return nil }

func newHTTP3TestCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestHTTP3ProxyConnectAndConnectUDP(t *testing.T) {
	var initialCnt atomic.Int32
	hub := newHTTP3MemUDPHub(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, &initialCnt)
	cert := newHTTP3TestCert(t, "proxy.example.com")

	var (
		mu          sync.Mutex
		gotTCPHosts []string
		gotUDPPaths []string
		wantAuth    = "Basic YWxpY2U6c2VjcmV0"
	)

	srv := &http3.Server{
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{cert}},
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Proxy-Authorization") != wantAuth {
				http.Error(w, "auth required", http.StatusProxyAuthRequired)
				return
			}
			if r.Method != http.MethodConnect {
				http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
				return
			}

			// RFC 9298 CONNECT-UDP
			if r.Proto == http3ConnectUDPProtocol {
				if ok, err := quic.ParseCapsuleProtocolHeader(r.Header.Values(http3.CapsuleProtocolHeader)); err != nil || !ok {
					http.Error(w, "missing Capsule-Protocol", http.StatusBadRequest)
					return
				}
				mu.Lock()
				gotUDPPaths = append(gotUDPPaths, r.URL.RequestURI())
				mu.Unlock()

				w.Header().Set(http3.CapsuleProtocolHeader, "?1")
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()

				str := w.(http3.HTTPStreamer).HTTPStream()
				defer str.Close()

				_ = http3.WriteCapsule(quicvarint.NewWriter(str), 0x88, []byte("skip-me"))
				badDG := append(quicvarint.Append(nil, 5), []byte("wrong-context")...)
				_ = str.SendDatagram(badDG)

				for {
					dg, err := str.ReceiveDatagram(r.Context())
					if err != nil {
						return
					}
					cid, n, err := quicvarint.Parse(dg)
					if err != nil || cid != http3UDPDatagramContextID {
						continue
					}
					reply := append(quicvarint.Append(nil, http3UDPDatagramContextID), append([]byte("udp:"), dg[n:]...)...)
					if err := str.SendDatagram(reply); err != nil {
						return
					}
				}
			}

			// RFC 9114 Section 4.4 HTTP/3 CONNECT (TCP)
			mu.Lock()
			gotTCPHosts = append(gotTCPHosts, r.Host)
			mu.Unlock()

			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()

			str := w.(http3.HTTPStreamer).HTTPStream()
			defer str.Close()
			buf := make([]byte, 1024)
			for {
				n, err := str.Read(buf)
				if n > 0 {
					if _, werr := str.Write(append([]byte("tcp:"), buf[:n]...)); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}),
	}
	go func() { _ = srv.Serve(hub) }()
	t.Cleanup(func() {
		closeAllHTTP3Clients()
		_ = srv.Close()
		_ = hub.Close()
	})

	prevOpener := http3OpenPacketConn
	http3OpenPacketConn = func(_ context.Context, _ string, _ int, _ string, opts quic.WriteOptions, frag bool) (net.PacketConn, *net.UDPAddr, error) {
		var pc net.PacketConn = hub.openClient()
		if frag || opts != (quic.WriteOptions{}) {
			pc = quic.WrapPacketConn(pc, opts, frag)
		}
		return pc, hub.serverAddr, nil
	}
	t.Cleanup(func() { http3OpenPacketConn = prevOpener })

	ob := &config.Outbound{
		Protocol:      config.ProtocolHTTP,
		Address:       "proxy.example.com:443",
		Authorization: wantAuth,
		Hints: config.Hints{
			HTTP: config.HTTPHintHTTP3,
			UDP:  config.UDPHintUDP | config.UDPHintQUIC,
			TLS:  config.TLSHintInsecure,
			QUIC: config.QUICHintFrag,
		},
		Timeout: 5000,
	}

	// Verify HTTP/3 proxy without udp hint rejects DialUDP.
	obNoUDP := &config.Outbound{
		Protocol: config.ProtocolHTTP,
		Address:  "proxy.example.com:443",
		Hints: config.Hints{
			HTTP: config.HTTPHintHTTP3,
			UDP:  config.UDPHintQUIC,
			TLS:  config.TLSHintInsecure,
		},
		Timeout: 2000,
	}
	if _, err := DialUDP(obNoUDP, "2001:db8::53", 53); err == nil {
		t.Fatal("expected HTTP/3 DialUDP without udp hint to fail")
	}

	// DialTCP via RFC 9114 HTTP/3 CONNECT (with initial payload).
	tcpConn, sender, err := DialTCP(ob, "example.com", 443, []byte("hello"), 0, 0)
	if err != nil {
		t.Fatalf("DialTCP(http3): %v", err)
	}
	if sender != nil {
		t.Fatalf("expected nil sender for http3, got %v", sender)
	}
	gotTCP := make([]byte, len("tcp:hello"))
	if _, err := io.ReadFull(tcpConn, gotTCP); err != nil {
		t.Fatalf("tcp Read: %v", err)
	}
	if string(gotTCP) != "tcp:hello" {
		t.Fatalf("tcp echo = %q, want tcp:hello", gotTCP)
	}
	_ = tcpConn.Close()

	// DialUDP via RFC 9298 CONNECT-UDP multiplexed on the same HTTP/3 connection.
	udpConn, err := DialUDP(ob, "2001:db8::53", 53)
	if err != nil {
		t.Fatalf("DialUDP(http3): %v", err)
	}
	_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := udpConn.Write([]byte("ping")); err != nil {
		t.Fatalf("udp Write: %v", err)
	}
	ubuf := make([]byte, 64)
	n, err := udpConn.Read(ubuf)
	if err != nil {
		t.Fatalf("udp Read: %v", err)
	}
	if string(ubuf[:n]) != "udp:ping" {
		t.Fatalf("udp echo = %q, want udp:ping", ubuf[:n])
	}
	_ = udpConn.Close()

	if gotInit := initialCnt.Load(); gotInit < 2 {
		t.Fatalf("expected fragmented outer QUIC Initial (>=2), got %d", gotInit)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotTCPHosts) != 1 || gotTCPHosts[0] != "example.com:443" {
		t.Fatalf("gotTCPHosts = %v, want [example.com:443]", gotTCPHosts)
	}
	if len(gotUDPPaths) != 1 || gotUDPPaths[0] != "/.well-known/masque/udp/2001%3Adb8%3A%3A53/53/" {
		t.Fatalf("gotUDPPaths = %v", gotUDPPaths)
	}
}

func TestHTTP3ConnectUDPRejectsMissingDatagramsOrCapsuleHeader(t *testing.T) {
	cases := []struct {
		name            string
		enableDatagrams bool
		capsuleHeader   string
		status          int
	}{
		{name: "no_datagrams", enableDatagrams: false, capsuleHeader: "?1", status: http.StatusOK},
		{name: "missing_capsule", enableDatagrams: true, capsuleHeader: "", status: http.StatusOK},
		{name: "false_capsule", enableDatagrams: true, capsuleHeader: "?0", status: http.StatusOK},
		{name: "http_403", enableDatagrams: true, capsuleHeader: "?1", status: http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hub := newHTTP3MemUDPHub(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, nil)
			cert := newHTTP3TestCert(t, "proxy.example.com")
			srv := &http3.Server{
				TLSConfig:       &tls.Config{Certificates: []tls.Certificate{cert}},
				EnableDatagrams: tc.enableDatagrams,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tc.capsuleHeader != "" {
						w.Header().Set(http3.CapsuleProtocolHeader, tc.capsuleHeader)
					}
					w.WriteHeader(tc.status)
				}),
			}
			go func() { _ = srv.Serve(hub) }()
			t.Cleanup(func() {
				closeAllHTTP3Clients()
				_ = srv.Close()
				_ = hub.Close()
			})

			prevOpener := http3OpenPacketConn
			http3OpenPacketConn = func(context.Context, string, int, string, quic.WriteOptions, bool) (net.PacketConn, *net.UDPAddr, error) {
				return hub.openClient(), hub.serverAddr, nil
			}
			t.Cleanup(func() { http3OpenPacketConn = prevOpener })

			ob := &config.Outbound{
				Protocol: config.ProtocolHTTP,
				Address:  "proxy.example.com:443",
				Hints: config.Hints{
					HTTP: config.HTTPHintHTTP3,
					UDP:  config.UDPHintUDP | config.UDPHintQUIC,
					TLS:  config.TLSHintInsecure,
				},
				Timeout: 2000,
			}
			if _, err := DialUDP(ob, "198.51.100.1", 53); err == nil {
				t.Fatalf("expected DialUDP to fail for %s", tc.name)
			}
		})
	}
}
