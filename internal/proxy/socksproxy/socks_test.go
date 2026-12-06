package socksproxy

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

func TestUoTFrames(t *testing.T) {
	frame := []byte{0, 3, 10, 1, 192, 0, 2, 1, 1, 187, 'a', 'b', 'c'}
	conn := fragmentedConn(frame)
	header, payload, err := readUoTFrame(conn, make([]byte, 264))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(header, frame[:10]) || string(payload) != "abc" {
		t.Fatalf("bad frame: %x %q", header, payload)
	}
	output := fragmentedConn(nil)
	if err := writeUoTFrame(output, header, payload, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(output.written.Bytes(), frame) {
		t.Fatalf("bad encoded frame: %x", output.written.Bytes())
	}
	for n := range frame {
		if _, _, err := readUoTFrame(fragmentedConn(frame[:n]), make([]byte, 264)); err == nil {
			t.Fatalf("accepted truncation at %d", n)
		}
	}
	for _, data := range [][]byte{{0, 0, 0}, {0, 0, 4}, {0, 0, 255}} {
		if _, _, err := readUoTFrame(fragmentedConn(data), make([]byte, 32)); err == nil {
			t.Fatalf("accepted invalid header: %x", data)
		}
	}
}

func TestSOCKSProxyRejectsFailedHandshake(t *testing.T) {
	conn := fragmentedConn([]byte{5, 1, 2})
	Serve(conn)
	if !bytes.Equal(conn.written.Bytes(), []byte{5, 255}) {
		t.Fatalf("bad rejection: %x", conn.written.Bytes())
	}
}
