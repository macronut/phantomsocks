package proxy

import (
	"bytes"
	"io"
	"net"
	"strings"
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
	dns.StoreCache(host, &dns.Records{IPv4Hint: &dns.RecordAddresses{Addresses: []net.IP{}}})
	dnsUpstream, err := dns.NewUpstream("test", "", "udp://127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	outbound := &config.Outbound{Protocol: config.ProtocolSOCKS5, DNS: dnsUpstream, Hints: config.Hints{IP: config.IPHintIPv4}}
	conn := &testConn{Reader: bytes.NewReader([]byte{5, 0, 5, 0})}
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
