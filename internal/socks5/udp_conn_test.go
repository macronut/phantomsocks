package socks5

import (
	"bytes"
	"net"
	"testing"
)

func TestUDPConnLargeDatagram(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	u := NewUDPConn(c, nil, "127.0.0.1", 53)
	payload := bytes.Repeat([]byte{0x42}, 4096)

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 8192)
		n, err := s.Read(buf)
		if err != nil {
			errCh <- err
			return
		}
		// Echo framed SOCKS5 UDP packet back intact.
		_, err = s.Write(buf[:n])
		errCh <- err
	}()

	if n, err := u.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("UDPConn.Write = (%d, %v)", n, err)
	}
	got := make([]byte, 8192)
	n, err := u.Read(got)
	if err != nil {
		t.Fatalf("UDPConn.Read failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("echo peer failed: %v", err)
	}
	if !bytes.Equal(got[:n], payload) {
		t.Fatalf("large UDP payload truncated/corrupted: got len=%d want len=%d", n, len(payload))
	}
}
