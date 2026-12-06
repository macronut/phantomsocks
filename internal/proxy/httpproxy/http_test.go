package httpproxy

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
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
