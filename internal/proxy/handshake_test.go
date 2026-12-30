package proxy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/socks5"
	"github.com/macronut/phantomsocks/internal/tlsutil"
)

type testConn struct {
	*bytes.Reader
	written bytes.Buffer
}

func (conn *testConn) Write(b []byte) (int, error)      { return conn.written.Write(b) }
func (conn *testConn) Close() error                     { return nil }
func (conn *testConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (conn *testConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (conn *testConn) SetDeadline(time.Time) error      { return nil }
func (conn *testConn) SetReadDeadline(time.Time) error  { return nil }
func (conn *testConn) SetWriteDeadline(time.Time) error { return nil }

func TestSOCKS5EmptyDNSAnswer(t *testing.T) {
	const host = "empty-answer.invalid"
	records := dns.LoadCache(host)
	t.Cleanup(func() {
		dns.CacheMutex.Lock()
		defer dns.CacheMutex.Unlock()
		if records == nil {
			delete(dns.Cache, host)
		} else {
			dns.Cache[host] = records
		}
	})
	dns.StoreCache(host, &dns.Records{IPv4Hint: &dns.RecordAddresses{TTL: dns.PermanentTTL, Addresses: []netip.Addr{}}})
	dnsUpstream, err := dns.NewUpstream("test", "", "udp://127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	outbound := &config.Outbound{Protocol: config.ProtocolSOCKS5, DNS: dnsUpstream, Hints: config.Hints{IP: config.IPHintIPv4}}
	conn := &testConn{Reader: bytes.NewReader([]byte{5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0})}
	if _, err := Handshake(outbound, conn, nil, host, 443); err != nil {
		t.Fatal(err)
	}
	expected := append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}, []byte(host)...)
	expected = append(expected, 1, 187)
	if !bytes.Equal(conn.written.Bytes(), expected) {
		t.Fatalf("expected domain fallback %x, got %x", expected, conn.written.Bytes())
	}
}

type chunkedConn struct {
	*bytes.Reader
	chunks []string
}

func (c *chunkedConn) Write(b []byte) (int, error) {
	c.chunks = append(c.chunks, string(b))
	return len(b), nil
}
func (c *chunkedConn) Close() error                     { return nil }
func (c *chunkedConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *chunkedConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *chunkedConn) SetDeadline(time.Time) error      { return nil }
func (c *chunkedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *chunkedConn) SetWriteDeadline(time.Time) error { return nil }

func TestWriteUserspacePayloadHTTPHostFrag(t *testing.T) {
	req := []byte("GET /index.html HTTP/1.1\r\nHost: blocked.example.com\r\nUser-Agent: test-agent-padding-bytes\r\n\r\n")
	offset, length := tlsutil.GetHost(req)
	if length == 0 || string(req[offset:offset+length]) != "blocked.example.com" {
		t.Fatalf("unexpected GetHost result: off=%d len=%d", offset, length)
	}

	conn := &chunkedConn{Reader: bytes.NewReader(nil)}
	if err := writeUserspacePayload(conn, req, offset, length, config.TCPHintFrag, 0); err != nil {
		t.Fatalf("writeUserspacePayload: %v", err)
	}

	if len(conn.chunks) != 4 {
		t.Fatalf("expected 4 TCP fragments, got %d: %q", len(conn.chunks), conn.chunks)
	}
	if conn.chunks[0] != "G" || conn.chunks[1] != "ET " {
		t.Fatalf("unexpected method split: %q %q", conn.chunks[0], conn.chunks[1])
	}
	for i, chunk := range conn.chunks {
		if strings.Contains(chunk, "blocked.example.com") {
			t.Fatalf("fragment %d still contains complete Host: %q", i, chunk)
		}
	}
	if strings.Join(conn.chunks, "") != string(req) {
		t.Fatalf("reassembled request mismatch")
	}
}

func TestWriteUserspacePayloadShortHostOOBNoPanic(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")
	offset, length := tlsutil.GetHost(req)
	conn := &chunkedConn{Reader: bytes.NewReader(nil)}
	if err := writeUserspacePayload(conn, req, offset, length, config.TCPHintOOB|config.TCPHintTTL, 3); err != nil {
		t.Fatalf("writeUserspacePayload short host OOB+TTL: %v", err)
	}
}

func TestKeepUserspaceHTTPKeepAlive(t *testing.T) {
	clientSide, proxyClient := net.Pipe()
	proxyUpstream, upstreamSide := net.Pipe()
	defer clientSide.Close()
	defer proxyClient.Close()
	defer proxyUpstream.Close()
	defer upstreamSide.Close()

	outbound := &config.Outbound{Hints: config.Hints{TCP: config.TCPHintFrag}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		keepUserspace(outbound, proxyClient, proxyUpstream)
	}()

	req2 := "GET /second HTTP/1.1\r\nHost: second.example.org\r\n\r\n"
	bodyChunk := "Host: not-a-request.example.org\r\n"

	var received []string
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		total := 0
		want := len(req2) + len(bodyChunk)
		for total < want {
			n, err := upstreamSide.Read(buf)
			if err != nil {
				return
			}
			received = append(received, string(buf[:n]))
			total += n
		}
		_, _ = upstreamSide.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	}()

	if _, err := clientSide.Write([]byte(req2)); err != nil {
		t.Fatalf("write req2: %v", err)
	}
	if _, err := clientSide.Write([]byte(bodyChunk)); err != nil {
		t.Fatalf("write bodyChunk: %v", err)
	}

	resp := make([]byte, 38)
	if _, err := io.ReadFull(clientSide, resp); err != nil {
		t.Fatalf("read resp: %v", err)
	}
	clientSide.Close()
	<-readDone
	<-done

	joined := strings.Join(received, "")
	if joined != req2+bodyChunk {
		t.Fatalf("reassembled stream mismatch: got %q", joined)
	}
	for i, chunk := range received {
		if strings.Contains(chunk, "second.example.org") {
			t.Fatalf("keep-alive request chunk %d was not split across Host: %q", i, chunk)
		}
	}
}

func TestHTTPConnectProxyAuthorization(t *testing.T) {
	t.Run("with credentials", func(t *testing.T) {
		outbound := &config.Outbound{
			Protocol:      config.ProtocolHTTP,
			Authorization: "Basic dXNlcjpwYXNz",
		}
		conn := &testConn{Reader: bytes.NewReader([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))}
		if _, err := Handshake(outbound, conn, nil, "example.com", 443); err != nil {
			t.Fatal(err)
		}
		want := "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
		if got := conn.written.String(); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("without credentials", func(t *testing.T) {
		outbound := &config.Outbound{Protocol: config.ProtocolHTTP}
		conn := &testConn{Reader: bytes.NewReader([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))}
		if _, err := Handshake(outbound, conn, nil, "example.com", 443); err != nil {
			t.Fatal(err)
		}
		want := "CONNECT example.com:443 HTTP/1.1\r\n\r\n"
		if got := conn.written.String(); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
}

func TestSOCKS5HandshakeAuthorization(t *testing.T) {
	auth, err := socks5.EncodeAuth("alice", "secret")
	if err != nil {
		t.Fatal(err)
	}
	outbound := &config.Outbound{
		Protocol:      config.ProtocolSOCKS5,
		Authorization: auth,
	}

	t.Run("accepted", func(t *testing.T) {
		conn := &testConn{Reader: bytes.NewReader([]byte{5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0})}
		if _, err := Handshake(outbound, conn, nil, "example.com", 443); err != nil {
			t.Fatal(err)
		}
		var want []byte
		want = append(want, 5, 2, 0, 2)
		want = append(want, auth...)
		want = append(want, 5, 1, 0, 3, byte(len("example.com")))
		want = append(want, "example.com"...)
		want = append(want, 1, 187)
		if !bytes.Equal(conn.written.Bytes(), want) {
			t.Fatalf("got %x, want %x", conn.written.Bytes(), want)
		}
	})

	t.Run("rejected", func(t *testing.T) {
		conn := &testConn{Reader: bytes.NewReader([]byte{5, 2, 1, 1})}
		if _, err := Handshake(outbound, conn, nil, "example.com", 443); err == nil {
			t.Fatal("expected error for rejected socks5 credentials")
		}
	})
}

func newTestSelfSignedCert(t *testing.T, dnsNames ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, pool
}

type memPipeEnd struct {
	mu     *sync.Mutex
	cond   *sync.Cond
	rBuf   *bytes.Buffer
	wBuf   *bytes.Buffer
	closed *bool
}

func newBufferedPipe() (net.Conn, net.Conn) {
	mu := &sync.Mutex{}
	cond := sync.NewCond(mu)
	aToB := &bytes.Buffer{}
	bToA := &bytes.Buffer{}
	closed := false
	a := &memPipeEnd{mu: mu, cond: cond, rBuf: bToA, wBuf: aToB, closed: &closed}
	b := &memPipeEnd{mu: mu, cond: cond, rBuf: aToB, wBuf: bToA, closed: &closed}
	return a, b
}

func (p *memPipeEnd) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.rBuf.Len() == 0 && !*p.closed {
		p.cond.Wait()
	}
	if p.rBuf.Len() == 0 {
		return 0, io.EOF
	}
	return p.rBuf.Read(b)
}

func (p *memPipeEnd) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if *p.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := p.wBuf.Write(b)
	p.cond.Broadcast()
	return n, err
}

func (p *memPipeEnd) Close() error {
	p.mu.Lock()
	*p.closed = true
	p.cond.Broadcast()
	p.mu.Unlock()
	return nil
}

func (p *memPipeEnd) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (p *memPipeEnd) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (p *memPipeEnd) SetDeadline(time.Time) error      { return nil }
func (p *memPipeEnd) SetReadDeadline(time.Time) error  { return nil }
func (p *memPipeEnd) SetWriteDeadline(time.Time) error { return nil }

func TestHTTPSProxyHandshakeCertVerification(t *testing.T) {
	cert, _ := newTestSelfSignedCert(t, "proxy.example.com")

	runHandshake := func(outbound *config.Outbound) (sni string, err error) {
		clientRaw, serverRaw := newBufferedPipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		sniCh := make(chan string, 1)
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			srv := tls.Server(serverRaw, &tls.Config{
				Certificates: []tls.Certificate{cert},
				GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
					sniCh <- chi.ServerName
					return nil, nil
				},
			})
			defer srv.Close()
			if err := srv.Handshake(); err != nil {
				return
			}
			var buf [256]byte
			if _, err := srv.Read(buf[:]); err == nil {
				_, _ = srv.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			}
		}()

		conn, err := Handshake(outbound, clientRaw, nil, "target.example.com", 443)
		if conn != nil {
			conn.Close()
		}
		serverRaw.Close()
		<-srvDone
		select {
		case sni = <-sniCh:
		default:
		}
		return sni, err
	}

	t.Run("default rejects untrusted cert and sends SNI", func(t *testing.T) {
		outbound := &config.Outbound{
			Protocol: config.ProtocolHTTP,
			Address:  "proxy.example.com:8443",
			Hints:    config.Hints{HTTP: config.HTTPHintHTTPS},
		}
		sni, err := runHandshake(outbound)
		var unknownAuth x509.UnknownAuthorityError
		if !errors.As(err, &unknownAuth) {
			t.Fatalf("expected x509.UnknownAuthorityError, got %v", err)
		}
		if sni != "proxy.example.com" {
			t.Fatalf("expected SNI proxy.example.com, got %q", sni)
		}
	})

	t.Run("insecure hint accepts self-signed cert", func(t *testing.T) {
		outbound := &config.Outbound{
			Protocol: config.ProtocolHTTP,
			Address:  "proxy.example.com:8443",
			Hints:    config.Hints{HTTP: config.HTTPHintHTTPS, TLS: config.TLSHintInsecure},
		}
		sni, err := runHandshake(outbound)
		if err != nil {
			t.Fatalf("expected insecure HTTPS proxy handshake to succeed, got %v", err)
		}
		if sni != "proxy.example.com" {
			t.Fatalf("expected SNI proxy.example.com, got %q", sni)
		}
	})
}

func TestStripTLSConfigVerification(t *testing.T) {
	cert, roots := newTestSelfSignedCert(t, "example.com")

	runTLS := func(conf *tls.Config) (sni string, err error) {
		clientRaw, serverRaw := newBufferedPipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		sniCh := make(chan string, 1)
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			srv := tls.Server(serverRaw, &tls.Config{
				Certificates: []tls.Certificate{cert},
				GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
					sniCh <- chi.ServerName
					return nil, nil
				},
			})
			defer srv.Close()
			_ = srv.Handshake()
		}()

		cli := tls.Client(clientRaw, conf)
		err = cli.Handshake()
		cli.Close()
		serverRaw.Close()
		<-srvDone
		select {
		case sni = <-sniCh:
		default:
		}
		return sni, err
	}

	t.Run("strip default rejects untrusted cert", func(t *testing.T) {
		conf := stripTLSConfig(&config.Outbound{}, "example.com", "example.com")
		sni, err := runTLS(conf)
		var unknownAuth x509.UnknownAuthorityError
		if !errors.As(err, &unknownAuth) {
			t.Fatalf("expected x509.UnknownAuthorityError, got %v", err)
		}
		if sni != "example.com" {
			t.Fatalf("expected SNI example.com, got %q", sni)
		}
	})

	t.Run("strip trusted CA succeeds for matching host", func(t *testing.T) {
		conf := stripTLSConfig(&config.Outbound{}, "example.com", "example.com")
		conf.RootCAs = roots
		if sni, err := runTLS(conf); err != nil || sni != "example.com" {
			t.Fatalf("expected verified strip handshake, got sni=%q err=%v", sni, err)
		}
	})

	t.Run("fronting omits SNI and verifies host against trusted CA", func(t *testing.T) {
		conf := stripTLSConfig(&config.Outbound{}, "example.com", "")
		conf.RootCAs = roots
		sni, err := runTLS(conf)
		if err != nil {
			t.Fatalf("expected verified fronting handshake to succeed, got %v", err)
		}
		if sni != "" {
			t.Fatalf("expected empty SNI for fronting, got %q", sni)
		}

		badConf := stripTLSConfig(&config.Outbound{}, "wrong.example", "")
		badConf.RootCAs = roots
		_, err = runTLS(badConf)
		var hostErr x509.HostnameError
		if !errors.As(err, &hostErr) {
			t.Fatalf("expected x509.HostnameError for mismatched fronting host, got %v", err)
		}
	})

	t.Run("fronting with insecure hint skips verification and omits SNI", func(t *testing.T) {
		conf := stripTLSConfig(&config.Outbound{Hints: config.Hints{TLS: config.TLSHintInsecure}}, "wrong.example", "")
		sni, err := runTLS(conf)
		if err != nil {
			t.Fatalf("expected insecure fronting handshake to succeed, got %v", err)
		}
		if sni != "" {
			t.Fatalf("expected empty SNI for fronting, got %q", sni)
		}
	})
}

func TestHandshakeSOCKS5BoundsAndClose(t *testing.T) {
	ob := &config.Outbound{Protocol: config.ProtocolSOCKS5}

	// 1. Oversized domain (>255B) must fail without panic and return non-nil conn.
	c1, s1 := net.Pipe()
	defer c1.Close()
	go func() {
		defer s1.Close()
		buf := make([]byte, 16)
		_, _ = s1.Read(buf)
		_, _ = s1.Write([]byte{0x05, 0x00})
	}()
	longHost := strings.Repeat("a", 300)
	retConn, _, err := handshakeSOCKS5(ob, c1, nil, longHost, 443, 0)
	if err == nil || retConn != c1 {
		t.Fatalf("oversized host: got (conn=%v, err=%v), want (c1, error)", retConn, err)
	}

	// 2. Auth failure must return non-nil conn so callers close the socket.
	c2, s2 := net.Pipe()
	defer c2.Close()
	go func() {
		defer s2.Close()
		buf := make([]byte, 16)
		_, _ = s2.Read(buf)
		_, _ = s2.Write([]byte{0x05, 0xFF})
	}()
	retConn, _, err = handshakeSOCKS5(ob, c2, nil, "example.com", 443, 0)
	if err == nil || retConn != c2 {
		t.Fatalf("auth failure: got (conn=%v, err=%v), want (c2, error)", retConn, err)
	}

	// 3. Byte-by-byte fragmented SOCKS5 reply preserves trailing payload without drift.
	c3, s3 := net.Pipe()
	defer c3.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer s3.Close()
		buf := make([]byte, 64)
		_, _ = s3.Read(buf)
		_, _ = s3.Write([]byte{0x05, 0x00})
		_, _ = s3.Read(buf)
		reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38}
		for _, b := range reply {
			_, _ = s3.Write([]byte{b})
		}
		_, _ = s3.Write([]byte("NEXT"))
	}()
	retConn, _, err = handshakeSOCKS5(ob, c3, nil, "example.com", 443, 0)
	if err != nil || retConn != c3 {
		t.Fatalf("fragmented reply failed: conn=%v err=%v", retConn, err)
	}
	_ = c3.SetReadDeadline(time.Now().Add(time.Second))
	tail := make([]byte, 4)
	if _, err := io.ReadFull(c3, tail); err != nil || string(tail) != "NEXT" {
		t.Fatalf("trailing payload corrupted: %q, %v", tail, err)
	}
	wg.Wait()
}

func TestReadHTTPProxyResponseHeadLongAndFragmented(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	resp := "HTTP/1.1 200 Connection Established\r\nX-Pad: " + strings.Repeat("Z", 200) + "\r\n\r\nTLS"
	go func() {
		defer s.Close()
		for i := 0; i < len(resp); i += 3 {
			_, _ = s.Write([]byte(resp[i:min(i+3, len(resp))]))
		}
	}()
	head, err := readHTTPProxyResponseHead(c, maxHTTPProxyRespHeader)
	if err != nil || !isHTTPProxyOK(head) {
		t.Fatalf("readHTTPProxyResponseHead = (%q, %v)", head, err)
	}
	tail := make([]byte, 3)
	if _, err := io.ReadFull(c, tail); err != nil || !bytes.Equal(tail, []byte("TLS")) {
		t.Fatalf("over-read past header end: got %q, err=%v", tail, err)
	}
}
