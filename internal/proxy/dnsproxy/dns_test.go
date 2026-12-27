package dnsproxy

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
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

func TestServeTCPShortRequest(t *testing.T) {
	var scratch [2048]byte
	for _, wire := range [][]byte{{0, 0}, {0, 5, 1, 2, 3, 4, 5}, {0, 11}} {
		if _, err := readTCPDNSMessage(bytes.NewReader(wire), scratch[:]); err == nil {
			t.Fatalf("expected readTCPDNSMessage to reject short frame %x", wire)
		}
	}
	conn := &testConn{Reader: bytes.NewReader([]byte{0, 0})}
	ServeTCP(conn)
}

func TestServeTCPLargeMessage(t *testing.T) {
	prevProfile := config.DefaultProfile
	config.DefaultProfile = &config.Profile{}
	t.Cleanup(func() { config.DefaultProfile = prevProfile })

	req := dns.PackRequest("example.com", 1, 7, "", 0)
	// Pad request past dnsMaxTCPMsgLength (2046) to confirm ServeTCP allocates and responds.
	padded := make([]byte, dnsMaxTCPMsgLength+100)
	copy(padded, req)
	// Set ARCOUNT=0 so GetQName ignores padding cleanly.
	binary.BigEndian.PutUint16(padded[10:12], 0)

	var wire bytes.Buffer
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(padded)))
	wire.Write(lenBuf[:])
	wire.Write(padded)

	conn := &testConn{Reader: bytes.NewReader(wire.Bytes())}
	ServeTCP(conn)
	if conn.written.Len() < 14 {
		t.Fatalf("expected valid DNS response for >2046B TCP request, got %d bytes", conn.written.Len())
	}
}

func TestServeDoHValidationAndEOF(t *testing.T) {
	prevProfile := config.DefaultProfile
	config.DefaultProfile = &config.Profile{}
	t.Cleanup(func() { config.DefaultProfile = prevProfile })

	// Normal small POST returns (n, io.EOF) on first Read.
	query := dns.PackRequest("example.com", 1, 9, "", 0)
	req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(query))
	w := httptest.NewRecorder()
	ServeDoH(w, req)
	if w.Code != http.StatusOK || w.Body.Len() < 12 {
		t.Fatalf("ServeDoH valid = (code=%d, len=%d), want (200, >=12)", w.Code, w.Body.Len())
	}

	// Empty body -> 400.
	wEmpty := httptest.NewRecorder()
	ServeDoH(wEmpty, httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(nil)))
	if wEmpty.Code != http.StatusBadRequest {
		t.Fatalf("ServeDoH empty code = %d, want 400", wEmpty.Code)
	}

	// Oversized body -> 400.
	wBig := httptest.NewRecorder()
	ServeDoH(wBig, httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(make([]byte, 0xFFFF+5))))
	if wBig.Code != http.StatusBadRequest {
		t.Fatalf("ServeDoH oversized code = %d, want 400", wBig.Code)
	}
}
