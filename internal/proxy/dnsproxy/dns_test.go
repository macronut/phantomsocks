package dnsproxy

import (
	"bytes"
	"net"
	"testing"
	"time"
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
	conn := &testConn{Reader: bytes.NewReader([]byte{0, 0})}
	ServeTCP(conn)
}
