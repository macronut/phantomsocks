package netutil

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestSplitHostPort(t *testing.T) {
	for _, tc := range []struct {
		input, host string
		port        int
	}{
		{"example.com", "example.com", 0},
		{"example.com:", "example.com", 0},
		{"example.com:443", "example.com", 443},
		{"example.com:+80", "example.com:+80", 0},
		{"example.com:99999999999999999999999", "example.com", 0},
		{"[::1]", "::1", 0},
		{"[::1]:8080", "::1", 8080},
		{":80", "", 80},
	} {
		if host, port := SplitHostPort(tc.input); host != tc.host || port != tc.port {
			t.Errorf("SplitHostPort(%q) = (%q, %d)", tc.input, host, port)
		}
	}
}

func TestRelayBidirectional(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, left := net.Pipe()
		right, server := net.Pipe()
		for _, conn := range []net.Conn{client, left, right, server} {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
		}
		done := make(chan error, 1)
		go func() { done <- Relay(left, right) }()
		transfer := func(dst, src net.Conn, message string) {
			t.Helper()
			written := make(chan error, 1)
			go func() { _, err := src.Write([]byte(message)); written <- err }()
			buf := make([]byte, len(message))
			if _, err := io.ReadFull(dst, buf); err != nil {
				t.Fatal(err)
			}
			if err := <-written; err != nil {
				t.Fatal(err)
			}
			if string(buf) != message {
				t.Fatalf("relay changed data: %q", buf)
			}
		}
		transfer(server, client, "request")
		transfer(client, server, "response")
		client.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		// Close remaining pipe ends so the second relay goroutine exits cleanly inside the bubble.
		left.Close()
		right.Close()
		server.Close()
	})
}
