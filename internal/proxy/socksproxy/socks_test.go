package socksproxy

import (
	"bytes"
	"net"
	"net/netip"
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

func BenchmarkReadUoT(b *testing.B) {
	frame := make([]byte, 1210)
	frame[0], frame[1], frame[2] = 4, 176, 10
	conn := &testConn{Reader: bytes.NewReader(frame)}
	buf := make([]byte, len(frame))
	for b.Loop() {
		conn.Reset(frame)
		if _, _, err := readUoTFrame(conn, buf); err != nil {
			b.Fatal(err)
		}
	}
}

func TestUDPMappedSessionKey(t *testing.T) {
	v4 := netip.MustParseAddrPort("192.0.2.1:1234")
	mapped := netip.MustParseAddrPort("[::ffff:192.0.2.1]:1234")
	if makeRawUDPSessionKey(v4, nil, "example.com", 443) != makeRawUDPSessionKey(mapped, nil, "example.com", 443) {
		t.Fatal("mapped source address created a distinct session")
	}
	dst4 := net.IPv4(198, 51, 100, 1).To4()
	dstMapped := net.ParseIP("::ffff:198.51.100.1")
	if makeRawUDPSessionKey(v4, dst4, "", 443) != makeRawUDPSessionKey(mapped, dstMapped, "", 443) {
		t.Fatal("mapped destination address created a distinct session")
	}
}

func TestUoTBufferReuse(t *testing.T) {
	frame := []byte{0, 3, 10, 1, 192, 0, 2, 1, 1, 187, 'a', 'b', 'c'}
	buf := make([]byte, len(frame))
	for _, size := range []int{0, 2, len(frame) - 1} {
		if _, _, err := readUoTFrame(fragmentedConn(frame), buf[:size]); err == nil {
			t.Fatalf("accepted buffer size %d", size)
		}
	}
	header, payload, err := readUoTFrame(fragmentedConn(frame), buf)
	if err != nil {
		t.Fatal(err)
	}
	saved := bytes.Clone(header)
	saved[1] = 99
	out := fragmentedConn(nil)
	if err := writeUoTFrame(out, saved, payload, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.written.Bytes(), frame) || saved[1] != 99 {
		t.Fatal("in-place framing changed payload or stored header")
	}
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
	if err := writeUoTFrame(output, header, payload, make([]byte, len(frame))); err != nil {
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

func TestServeSOCKS4MissingNullTerminator(t *testing.T) {
	// VER=4, CMD=1, PORT=443, IP=0.0.0.1, UserID="abc" (no terminating null byte).
	req := []byte{0x04, 0x01, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01, 'a', 'b', 'c'}
	conn := &testConn{Reader: bytes.NewReader(req)}
	Serve(conn)
	got := conn.written.Bytes()
	if len(got) < 2 || got[0] != 0 || got[1] != 91 {
		t.Fatalf("expected SOCKS4 reject (0, 91), got %x", got)
	}
}

func TestInterceptDNSTCPRejectsShortFrame(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		interceptDNSTCP(s)
	}()

	// Length 5 (< 12-byte DNS header) must be rejected immediately without allocating/waiting.
	if _, err := c.Write([]byte{0x00, 0x05}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("interceptDNSTCP did not reject short DNS frame immediately")
	}
}
