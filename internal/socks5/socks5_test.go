package socks5

import (
	"bytes"
	"io"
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

type datagramTestConn struct {
	*testConn
	packets [][]byte
	closed  bool
}

func (c *datagramTestConn) Read(b []byte) (int, error) {
	if len(c.packets) == 0 {
		return 0, io.EOF
	}
	packet := c.packets[0]
	c.packets = c.packets[1:]
	return copy(b, packet), nil
}

func (c *datagramTestConn) Close() error { c.closed = true; return nil }

func TestReadRequest(t *testing.T) {
	ipv6 := append([]byte{5, 1, 0, 4}, net.ParseIP("2001:db8::1").To16()...)
	ipv6 = append(ipv6, 1, 187)
	for _, tt := range []struct {
		name     string
		data     []byte
		host, ip string
	}{
		{"ipv4", []byte{5, 1, 0, 1, 192, 0, 2, 1, 1, 187}, "", "192.0.2.1"},
		{"domain", []byte{5, 1, 0, 3, 3, 'a', '.', 'b', 1, 187}, "a.b", ""},
		{"ipv6", ipv6, "", "2001:db8::1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadRequest(fragmentedConn(tt.data))
			if err != nil {
				t.Fatal(err)
			}
			if got.Cmd != 1 || got.Port != 443 || got.Host != tt.host || (tt.ip != "" && !got.Addr.Equal(net.ParseIP(tt.ip))) {
				t.Fatalf("bad request: %+v", got)
			}
			for n := 0; n < len(tt.data); n++ {
				if _, err := ReadRequest(fragmentedConn(tt.data[:n])); err == nil {
					t.Fatalf("accepted truncation at %d", n)
				}
			}
		})
	}
	for _, data := range [][]byte{{4, 1, 0, 1}, {5, 1, 1, 1}, {5, 1, 0, 9}, {5, 1, 0, 3, 0}} {
		if _, err := ReadRequest(fragmentedConn(data)); err == nil {
			t.Fatalf("accepted invalid request: %x", data)
		}
	}
}

func TestServerNegotiate(t *testing.T) {
	for _, tt := range []struct {
		name        string
		data, reply []byte
		ok          bool
	}{
		{"no auth", []byte{2, 2, 0}, []byte{5, 0}, true},
		{"unsupported auth", []byte{1, 2}, []byte{5, 255}, false},
		{"no methods", []byte{0}, []byte{5, 255}, false},
		{"truncated", []byte{2, 0}, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := fragmentedConn(tt.data)
			err := ServerNegotiate(conn)
			if (err == nil) != tt.ok || !bytes.Equal(conn.written.Bytes(), tt.reply) {
				t.Fatalf("err=%v, reply=%x", err, conn.written.Bytes())
			}
		})
	}
}

func TestClientAuthentication(t *testing.T) {
	for _, tt := range []struct {
		name  string
		reply []byte
		ok    bool
	}{
		{"accepted", []byte{5, 2, 1, 0}, true},
		{"rejected", []byte{5, 2, 1, 1}, false},
		{"unsupported", []byte{5, 255}, false},
		{"truncated", []byte{5}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := fragmentedConn(tt.reply)
			err := Negotiate(conn, "u", "p")
			if (err == nil) != tt.ok {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.ok && !bytes.Equal(conn.written.Bytes(), []byte{5, 2, 0, 2, 1, 1, 'u', 1, 'p'}) {
				t.Fatalf("bad authentication bytes: %x", conn.written.Bytes())
			}
		})
	}
}

func TestEncodeAndNegotiateAuth(t *testing.T) {
	if auth, err := EncodeAuth("", ""); err != nil || auth != "" {
		t.Fatalf("empty credentials: got (%q, %v), want (\"\", nil)", auth, err)
	}
	if _, err := EncodeAuth(string(bytes.Repeat([]byte{'a'}, 256)), "p"); err == nil {
		t.Fatal("expected error for >255-byte username")
	}
	if _, err := EncodeAuth("u", string(bytes.Repeat([]byte{'p'}, 256))); err == nil {
		t.Fatal("expected error for >255-byte password")
	}

	auth, err := EncodeAuth("alice", "secret")
	if err != nil {
		t.Fatalf("EncodeAuth: %v", err)
	}
	wantPayload := "\x01\x05alice\x06secret"
	if auth != wantPayload {
		t.Fatalf("EncodeAuth payload = %x, want %x", auth, wantPayload)
	}

	t.Run("no auth", func(t *testing.T) {
		conn := fragmentedConn([]byte{5, 0})
		n, err := NegotiateAuth(conn, "")
		if err != nil || n != 3 {
			t.Fatalf("NegotiateAuth no-auth = (%d, %v), want (3, nil)", n, err)
		}
	})

	t.Run("server selects no auth", func(t *testing.T) {
		conn := fragmentedConn([]byte{5, 0})
		n, err := NegotiateAuth(conn, auth)
		if err != nil || n != 4 {
			t.Fatalf("NegotiateAuth fallback no-auth = (%d, %v), want (4, nil)", n, err)
		}
		if !bytes.Equal(conn.written.Bytes(), []byte{5, 2, 0, 2}) {
			t.Fatalf("written = %x, want 05020002", conn.written.Bytes())
		}
	})

	t.Run("server selects userpass", func(t *testing.T) {
		conn := fragmentedConn([]byte{5, 2, 1, 0})
		n, err := NegotiateAuth(conn, auth)
		if err != nil || n != 4+len(auth) {
			t.Fatalf("NegotiateAuth userpass = (%d, %v), want (%d, nil)", n, err, 4+len(auth))
		}
	})
}

func FuzzReadRequest(f *testing.F) {
	f.Add([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	f.Add([]byte{5, 1, 0, 3, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		request, err := ReadRequest(fragmentedConn(data))
		if err == nil && request.Host == "" && len(request.Addr) != 4 && len(request.Addr) != 16 {
			t.Fatal("accepted request without address")
		}
	})
}

func TestUDPConn(t *testing.T) {
	for _, tt := range []struct {
		name, host string
		header     []byte
	}{
		{"ipv4", "192.0.2.1", []byte{0, 0, 0, 1, 192, 0, 2, 1, 0, 53}},
		{"domain", "a.b", []byte{0, 0, 0, 3, 3, 'a', '.', 'b', 0, 53}},
		{"ipv6", "::1", []byte{0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 53}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			transport := &datagramTestConn{testConn: &testConn{Reader: bytes.NewReader(nil)}}
			control := &datagramTestConn{}
			conn := NewUDPConn(transport, control, tt.host, 53)
			// Exercise growth beyond the initial write buffer.
			payload := bytes.Repeat([]byte{'x'}, 4096)
			if n, err := conn.Write(payload); err != nil || n != len(payload) {
				t.Fatalf("write: %d, %v", n, err)
			}
			expected := append(append([]byte(nil), tt.header...), payload...)
			if !bytes.Equal(transport.written.Bytes(), expected) {
				t.Fatal("incorrect UDP encapsulation")
			}
			fragmented := append([]byte(nil), tt.header...)
			fragmented[2] = 1
			fragmented = append(fragmented, 'x')
			transport.packets = [][]byte{{0}, fragmented, tt.header, append(append([]byte(nil), tt.header...), []byte("reply")...)}
			buf := make([]byte, 32)
			n, err := conn.Read(buf)
			if err != nil || string(buf[:n]) != "reply" {
				t.Fatalf("read: %q, %v", buf[:n], err)
			}
			if _, err := conn.Read(buf); err != io.EOF {
				t.Fatalf("expected EOF: %v", err)
			}
			conn.Close()
			if !transport.closed || !control.closed {
				t.Fatal("association sockets not both closed")
			}
			for n := 0; n < len(tt.header); n++ {
				if UDPHeaderLen(tt.header[:n]) != 0 {
					t.Fatalf("accepted truncated header at %d", n)
				}
			}
		})
	}
}

func FuzzUDPHeaderLen(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53})
	f.Add([]byte{0, 0, 0, 3, 255})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		n := UDPHeaderLen(data)
		if n < 0 || n > len(data) || (n != 0 && n < 7) {
			t.Fatalf("invalid header length %d", n)
		}
	})
}
