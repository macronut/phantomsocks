package tlsutil

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

type writeCaptureConn struct {
	bytes.Buffer
}

func (c *writeCaptureConn) Read([]byte) (int, error)   { return 0, nil }
func (c *writeCaptureConn) Close() error               { return nil }
func (c *writeCaptureConn) LocalAddr() net.Addr        { return &net.TCPAddr{} }
func (c *writeCaptureConn) RemoteAddr() net.Addr       { return &net.TCPAddr{} }
func (c *writeCaptureConn) SetDeadline(time.Time) error      { return nil }
func (c *writeCaptureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *writeCaptureConn) SetWriteDeadline(time.Time) error { return nil }

func TestHTTPMoveSafetyAndLongURL(t *testing.T) {
	// CRLF in target path must be rejected.
	var c writeCaptureConn
	crlfReq := []byte("GET /ok\r\nSet-Cookie: evil=1 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if HTTPMove(&c, "https", crlfReq) {
		t.Fatalf("expected CRLF target to be rejected, wrote %q", c.String())
	}

	// POST with lowercase host header.
	c.Reset()
	postReq := []byte("POST /a/b HTTP/1.1\r\nhost: example.com\r\n\r\n")
	if !HTTPMove(&c, "https", postReq) {
		t.Fatal("expected POST HTTPMove to succeed")
	}
	if !strings.HasPrefix(c.String(), "HTTP/1.1 302 Found\r\nLocation: https://example.com/a/b\r\n") {
		t.Fatalf("unexpected Location response: %q", c.String())
	}

	// Long URL > 1460 bytes must not truncate terminating CRLFCRLF.
	c.Reset()
	longPath := "/" + strings.Repeat("p", 1600)
	longReq := []byte("GET " + longPath + " HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if !HTTPMove(&c, "h3", longReq) {
		t.Fatal("expected long URL HTTPMove to succeed")
	}
	if !strings.HasSuffix(c.String(), "\r\nContent-Length: 0\r\n\r\n") {
		t.Fatalf("long HTTPMove response was truncated: tail=%q", c.String()[max(0, c.Len()-40):])
	}
}
