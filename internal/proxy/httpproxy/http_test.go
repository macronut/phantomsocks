package httpproxy

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/quic"
)

type testConn struct {
	*bytes.Reader
	written bytes.Buffer
}

func (c *testConn) Write(b []byte) (int, error)      { return c.written.Write(b) }
func (c *testConn) Close() error                     { return nil }
func (c *testConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *testConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *testConn) SetDeadline(time.Time) error      { return nil }
func (c *testConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testConn) SetWriteDeadline(time.Time) error { return nil }

type fragmentedTestConn struct{ *testConn }

func (c fragmentedTestConn) Read(b []byte) (int, error) {
	if len(b) > 1 {
		b = b[:1]
	}
	return c.testConn.Read(b)
}

func fragmentedConn(data []byte) fragmentedTestConn {
	return fragmentedTestConn{&testConn{Reader: bytes.NewReader(data)}}
}

func TestParseHTTPProxy(t *testing.T) {
	request := "POST http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nProxy-Authorization: secret\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\r\nbodyNEXT"
	// Split the request line between the initial buffer and the connection.
	conn := fragmentedConn([]byte(request[9:]))
	header, client, err := parseHTTPProxy(conn, []byte(request[:9]))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(header)))
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.Body.Close()
	body, err := io.ReadAll(parsed.Body)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.RequestURI != "/path?q=1" || parsed.Host != "example.com" || string(body) != "body" {
		t.Fatalf("bad forwarded request: %q", header)
	}
	for _, name := range []string{"Proxy-Authorization", "Proxy-Connection", "Connection"} {
		if parsed.Header.Get(name) != "" {
			t.Fatalf("forwarded %s", name)
		}
	}
	leftover, err := io.ReadAll(client)
	if err != nil || string(leftover) != "NEXT" {
		t.Fatalf("lost following data: %q, %v", leftover, err)
	}
}

func TestHTTPProxyBufferedUpgrade(t *testing.T) {
	request := []byte("GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nFRAME")
	header, client, err := parseHTTPProxy(fragmentedConn([]byte("TAIL")), request)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(header)))
	if err != nil {
		t.Fatal(err)
	}
	parsed.Body.Close()
	if parsed.Header.Get("Upgrade") != "websocket" || parsed.Header.Get("Connection") != "Upgrade" {
		t.Fatalf("lost upgrade headers: %q", header)
	}
	data, err := io.ReadAll(client)
	if err != nil || string(data) != "FRAMETAIL" {
		t.Fatalf("lost buffered data: %q, %v", data, err)
	}
}

func TestParseHTTPProxyRejectsInvalidRequests(t *testing.T) {
	for _, request := range []string{"garbage\r\n\r\n", "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n", "GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nx"} {
		if _, _, err := parseHTTPProxy(fragmentedConn(nil), []byte(request)); err == nil {
			t.Fatalf("accepted invalid request: %q", request)
		}
	}
}

func TestHTTPConnectWithoutHost(t *testing.T) {
	for _, request := range []string{"CONNECT\r\n\r\n", "CONNECT :443 HTTP/1.1\r\n\r\n"} {
		conn := &testConn{Reader: bytes.NewReader([]byte(request))}
		Serve(conn)
		if conn.written.Len() != 0 {
			t.Fatalf("invalid CONNECT was accepted: %q", conn.written.String())
		}
	}
}

type memRing struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newMemRing() *memRing {
	r := &memRing{}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *memRing) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.buf.Len() == 0 {
		if r.closed {
			return 0, io.EOF
		}
		r.cond.Wait()
	}
	return r.buf.Read(p)
}

func (r *memRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, net.ErrClosed
	}
	n, err := r.buf.Write(p)
	r.cond.Broadcast()
	return n, err
}

func (r *memRing) Close() {
	r.mu.Lock()
	r.closed = true
	r.cond.Broadcast()
	r.mu.Unlock()
}

type memPipeEnd struct {
	r, w *memRing
}

func newMemPipePair() (net.Conn, net.Conn) {
	a2b := newMemRing()
	b2a := newMemRing()
	return &memPipeEnd{r: b2a, w: a2b}, &memPipeEnd{r: a2b, w: b2a}
}

func (e *memPipeEnd) Read(p []byte) (int, error)  { return e.r.Read(p) }
func (e *memPipeEnd) Write(p []byte) (int, error) { return e.w.Write(p) }
func (e *memPipeEnd) Close() error {
	e.r.Close()
	e.w.Close()
	return nil
}
func (e *memPipeEnd) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
}
func (e *memPipeEnd) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
}
func (e *memPipeEnd) SetDeadline(time.Time) error      { return nil }
func (e *memPipeEnd) SetReadDeadline(time.Time) error  { return nil }
func (e *memPipeEnd) SetWriteDeadline(time.Time) error { return nil }

func TestParseConnectUDPTargetPath(t *testing.T) {
	tests := []struct {
		raw      string
		wantHost string
		wantPort int
		wantErr  bool
	}{
		{raw: "/.well-known/masque/udp/198.51.100.1/53/", wantHost: "198.51.100.1", wantPort: 53},
		{raw: "/.well-known/masque/udp/2001%3Adb8%3A%3A53/53/", wantHost: "2001:db8::53", wantPort: 53},
		{raw: "/.well-known/masque/udp/dns.example.com/443", wantHost: "dns.example.com", wantPort: 443},
		{raw: "/.well-known/masque/udp/198.51.100.1/53/?foo=1", wantHost: "198.51.100.1", wantPort: 53},
		{raw: "/other/198.51.100.1/53/", wantErr: true},
		{raw: "/.well-known/masque/udp/198.51.100.1/0/", wantErr: true},
		{raw: "/.well-known/masque/udp/198.51.100.1/70000/", wantErr: true},
		{raw: "/.well-known/masque/udp/198.51.100.1/", wantErr: true},
		{raw: "/.well-known/masque/udp/198.51.100.1/53/extra/", wantErr: true},
	}
	for _, tc := range tests {
		host, port, err := parseConnectUDPTargetPath(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseConnectUDPTargetPath(%q) = (%q, %d), want error", tc.raw, host, port)
			}
			continue
		}
		if err != nil || host != tc.wantHost || port != tc.wantPort {
			t.Fatalf("parseConnectUDPTargetPath(%q) = (%q, %d, %v), want (%q, %d, nil)", tc.raw, host, port, err, tc.wantHost, tc.wantPort)
		}
	}
}

func TestHTTPProxyConnectUDP(t *testing.T) {
	prevProfile := config.DefaultProfile
	prevOutbound := config.DefaultOutbound
	prevDial := dialConnectUDPUpstream
	t.Cleanup(func() {
		config.DefaultProfile = prevProfile
		config.DefaultOutbound = prevOutbound
		dialConnectUDPUpstream = prevDial
	})

	config.DefaultProfile = nil
	config.DefaultOutbound = &config.Outbound{
		Protocol: config.ProtocolDirect,
		Hints:    config.Hints{UDP: config.UDPHintUDP},
	}

	var gotHost string
	var gotPort int
	var mu sync.Mutex
	dialConnectUDPUpstream = func(_ *config.Outbound, host string, port int) (net.Conn, error) {
		mu.Lock()
		gotHost, gotPort = host, port
		mu.Unlock()
		uClient, uServer := newMemPipePair()
		go func() {
			defer uServer.Close()
			buf := make([]byte, 2048)
			for {
				n, err := uServer.Read(buf)
				if err != nil {
					return
				}
				if _, err := uServer.Write(append([]byte("echo:"), buf[:n]...)); err != nil {
					return
				}
			}
		}()
		return uClient, nil
	}

	cSide, sSide := newMemPipePair()
	done := make(chan struct{})
	go func() {
		defer close(done)
		Serve(sSide)
	}()

	// Send RFC 9298 §3.4 Upgrade request with percent-encoded IPv6 AND an initial DATAGRAM capsule
	// coalesced in the same write to verify bufio.Reader preservation.
	var req bytes.Buffer
	req.WriteString("GET /.well-known/masque/udp/2001%3Adb8%3A%3A53/53/ HTTP/1.1\r\n")
	req.WriteString("Host: proxy.example.com\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("Upgrade: connect-udp\r\n")
	req.WriteString("Capsule-Protocol: ?1\r\n\r\n")
	// Coalesced DATAGRAM capsule: type=0x00, len=5 (ctx=0x00 + "ping")
	req.Write([]byte{0x00, 0x05, 0x00, 'p', 'i', 'n', 'g'})
	if _, err := cSide.Write(req.Bytes()); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(cSide)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
	if !proxy.HeaderContainsToken(resp.Header.Values("Connection"), "upgrade") ||
		!proxy.HeaderContainsToken(resp.Header.Values("Upgrade"), "connect-udp") {
		t.Fatalf("unexpected upgrade response headers: %v", resp.Header)
	}
	if ok, err := quic.ParseCapsuleProtocolHeader(resp.Header.Values("Capsule-Protocol")); err != nil || !ok {
		t.Fatalf("Capsule-Protocol = (%v, %v), want (true, nil)", ok, err)
	}

	capConn := proxy.NewCapsuleConnectUDPConn(cSide, br, cSide.RemoteAddr())
	buf := make([]byte, 64)
	n, err := capConn.Read(buf)
	if err != nil || string(buf[:n]) != "echo:ping" {
		t.Fatalf("first reply = (%q, %v), want echo:ping", buf[:n], err)
	}

	if _, err := capConn.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}
	n, err = capConn.Read(buf)
	if err != nil || string(buf[:n]) != "echo:second" {
		t.Fatalf("second reply = (%q, %v), want echo:second", buf[:n], err)
	}

	_ = capConn.Close()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if gotHost != "2001:db8::53" || gotPort != 53 {
		t.Fatalf("upstream dialed (%q, %d), want (2001:db8::53, 53)", gotHost, gotPort)
	}
}

func TestHTTPProxyConnectUDPRejections(t *testing.T) {
	prevProfile := config.DefaultProfile
	prevOutbound := config.DefaultOutbound
	prevDial := dialConnectUDPUpstream
	t.Cleanup(func() {
		config.DefaultProfile = prevProfile
		config.DefaultOutbound = prevOutbound
		dialConnectUDPUpstream = prevDial
	})

	cases := []struct {
		name       string
		request    string
		outbound   *config.Outbound
		dialErr    error
		wantStatus string
	}{
		{
			name: "missing_capsule_protocol",
			request: "GET /.well-known/masque/udp/198.51.100.1/53/ HTTP/1.1\r\n" +
				"Host: proxy.example.com\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n\r\n",
			outbound:   &config.Outbound{Hints: config.Hints{UDP: config.UDPHintUDP}},
			wantStatus: "400 Bad Request",
		},
		{
			name: "capsule_protocol_false",
			request: "GET /.well-known/masque/udp/198.51.100.1/53/ HTTP/1.1\r\n" +
				"Host: proxy.example.com\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?0\r\n\r\n",
			outbound:   &config.Outbound{Hints: config.Hints{UDP: config.UDPHintUDP}},
			wantStatus: "400 Bad Request",
		},
		{
			name: "bad_path",
			request: "GET /.well-known/masque/udp/198.51.100.1/invalid/ HTTP/1.1\r\n" +
				"Host: proxy.example.com\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n",
			outbound:   &config.Outbound{Hints: config.Hints{UDP: config.UDPHintUDP}},
			wantStatus: "400 Bad Request",
		},
		{
			name: "udp_not_allowed",
			request: "GET /.well-known/masque/udp/198.51.100.1/53/ HTTP/1.1\r\n" +
				"Host: proxy.example.com\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n",
			outbound:   &config.Outbound{Protocol: config.ProtocolDirect},
			wantStatus: "403 Forbidden",
		},
		{
			name: "upstream_dial_error",
			request: "GET /.well-known/masque/udp/198.51.100.1/53/ HTTP/1.1\r\n" +
				"Host: proxy.example.com\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n",
			outbound:   &config.Outbound{Hints: config.Hints{UDP: config.UDPHintUDP}},
			dialErr:    errors.New("unreachable"),
			wantStatus: "502 Bad Gateway",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config.DefaultProfile = nil
			config.DefaultOutbound = tc.outbound
			dialConnectUDPUpstream = func(*config.Outbound, string, int) (net.Conn, error) {
				if tc.dialErr != nil {
					return nil, tc.dialErr
				}
				c1, c2 := newMemPipePair()
				_ = c2.Close()
				return c1, nil
			}
			conn := &testConn{Reader: bytes.NewReader([]byte(tc.request))}
			Serve(conn)
			got := conn.written.String()
			if !strings.Contains(got, tc.wantStatus) {
				t.Fatalf("response = %q, want status %q", got, tc.wantStatus)
			}
		})
	}
}

func TestParseHTTPProxyLargeInitialAndChunkedTrailer(t *testing.T) {
	// 1. initial > 4096 bytes must not drop trailing unread bytes.
	tail := strings.Repeat("Z", 5000)
	raw := "POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n" + tail
	header, client, err := parseHTTPProxy(fragmentedConn([]byte("END")), []byte(raw))
	if err != nil {
		t.Fatalf("parseHTTPProxy failed: %v", err)
	}
	if !strings.Contains(string(header), "Trailer: X-Checksum") {
		t.Fatalf("chunked request lost Trailer header: %q", header)
	}
	rest, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("read leftover: %v", err)
	}
	want := tail + "END"
	if string(rest) != want {
		t.Fatalf("leftover len=%d, want len=%d", len(rest), len(want))
	}
}

func TestHTTPConnectConsumesFullHeaders(t *testing.T) {
	prevProfile := config.DefaultProfile
	prevOutbound := config.DefaultOutbound
	t.Cleanup(func() {
		config.DefaultProfile = prevProfile
		config.DefaultOutbound = prevOutbound
	})

	// Echo server to verify the tunneled stream begins with TLS bytes, not leftover headers.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotCh := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 32)
		n, _ := c.Read(buf)
		gotCh <- append([]byte(nil), buf[:n]...)
	}()

	config.DefaultProfile = &config.Profile{}
	config.DefaultOutbound = &config.Outbound{Protocol: config.ProtocolDirect}

	cSide, sSide := newMemPipePair()
	go Serve(sSide)

	longHeader := "X-Pad: " + strings.Repeat("A", 2048) + "\r\n"
	req := "CONNECT " + ln.Addr().String() + " HTTP/1.1\r\n" +
		"Host: " + ln.Addr().String() + "\r\n" +
		"Proxy-Authorization: secret\r\n" +
		longHeader + "\r\n" +
		"\x16\x03\x01CLIENTHELLO"
	// Split across two writes before the end of headers.
	split := 40
	if _, err := cSide.Write([]byte(req[:split])); err != nil {
		t.Fatal(err)
	}
	if _, err := cSide.Write([]byte(req[split:])); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(cSide)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}

	got := <-gotCh
	if string(got) != "\x16\x03\x01CLIENTHELLO" {
		t.Fatalf("tunnel stream polluted with headers: got %q", got)
	}
	_ = cSide.Close()
}

type deadlineTrackingConn struct {
	net.Conn
	mu            sync.Mutex
	deadline      time.Time
	writeDeadline time.Time
	sawWriteDL    bool
}

func (c *deadlineTrackingConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func (c *deadlineTrackingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	if !t.IsZero() {
		c.sawWriteDL = true
	}
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *deadlineTrackingConn) lastReadDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deadline
}

func (c *deadlineTrackingConn) sawNonZeroWriteDeadline() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sawWriteDL
}

func TestServeKeepsReadDeadlineForInlineBody(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	tracked := &deadlineTrackingConn{Conn: serverConn}

	done := make(chan struct{})
	go func() {
		defer close(done)
		Serve(tracked)
	}()

	req := "POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 64\r\n\r\n"
	if _, err := clientConn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}

	// Give Serve a moment to parse headers and enter io.ReadAll(req.Body).
	time.Sleep(50 * time.Millisecond)
	if deadline := tracked.lastReadDeadline(); deadline.IsZero() {
		t.Fatal("Serve cleared read deadline before reading inline HTTP body")
	}

	// Closing the client unblocks io.ReadAll so Serve exits promptly.
	_ = clientConn.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Serve did not exit after client closed")
	}
}

type closeTrackConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestServeConnectUDPWriteDeadlineAndCleanup(t *testing.T) {
	prevProfile := config.DefaultProfile
	prevOutbound := config.DefaultOutbound
	prevDial := dialConnectUDPUpstream
	t.Cleanup(func() {
		config.DefaultProfile = prevProfile
		config.DefaultOutbound = prevOutbound
		dialConnectUDPUpstream = prevDial
	})

	config.DefaultProfile = nil
	config.DefaultOutbound = &config.Outbound{
		Protocol: config.ProtocolDirect,
		Hints:    config.Hints{UDP: config.UDPHintUDP},
	}

	var trackedUpstream *closeTrackConn
	dialConnectUDPUpstream = func(_ *config.Outbound, _ string, _ int) (net.Conn, error) {
		uClient, uServer := newMemPipePair()
		t.Cleanup(func() { _ = uServer.Close() })
		trackedUpstream = &closeTrackConn{Conn: uClient}
		return trackedUpstream, nil
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	tracked := &deadlineTrackingConn{Conn: serverConn}

	done := make(chan struct{})
	go func() {
		defer close(done)
		Serve(tracked)
	}()

	req := "GET /.well-known/masque/udp/198.51.100.1/53/ HTTP/1.1\r\n" +
		"Host: proxy.example\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: connect-udp\r\n" +
		"Capsule-Protocol: ?1\r\n\r\n"
	if _, err := clientConn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}

	// Do not read the 101 response; wait until write deadline is set.
	deadline := time.Now().Add(time.Second)
	for !tracked.sawNonZeroWriteDeadline() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !tracked.sawNonZeroWriteDeadline() {
		t.Fatal("serveConnectUDPRequest did not set write deadline before writing 101 response")
	}

	_ = clientConn.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Serve did not exit after client closed")
	}
	if trackedUpstream == nil || !trackedUpstream.closed.Load() {
		t.Fatal("expected upstream UDP conn to be closed on failed 101 write")
	}
}
