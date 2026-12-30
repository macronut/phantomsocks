package netutil

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestAsyncUDPTableDrainLimitsAndCleanup(t *testing.T) {
	table := NewAsyncUDPTable[string](1, 1, 2, time.Minute)

	dialBlock := make(chan struct{})
	dialed := make(chan struct{})
	var (
		mu       sync.Mutex
		received []string
	)
	done := make(chan struct{})

	err := table.Start("k1", [][]byte{[]byte("p0")}, func() (net.Conn, error) {
		close(dialed)
		<-dialBlock
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			buf := make([]byte, 64)
			for {
				n, rerr := s.Read(buf)
				if rerr != nil {
					return
				}
				mu.Lock()
				received = append(received, string(buf[:n]))
				mu.Unlock()
			}
		}()
		return c, nil
	}, nil, func(_ *AsyncUDPSession, conn net.Conn) {
		defer close(done)
		// Wait briefly for direct post-ready write, then close.
		time.Sleep(30 * time.Millisecond)
		_ = conn.Close()
	})
	if err != nil {
		t.Fatalf("Start k1 failed: %v", err)
	}
	<-dialed

	// Session limit enforced.
	if err := table.Start("k2", nil, func() (net.Conn, error) { return nil, errors.New("unexpected") }, nil, nil); !errors.Is(err, ErrUDPSessionLimit) {
		t.Fatalf("expected ErrUDPSessionLimit, got %v", err)
	}

	// Queue pending packet (maxQueued=2: p0 + p1 accepted, p2 dropped).
	if found, err := table.WriteExisting("k1", []byte("p1")); !found || err != nil {
		t.Fatalf("WriteExisting p1 = (%v, %v), want (true, nil)", found, err)
	}
	if found, err := table.WriteExisting("k1", []byte("p2")); !found || err != nil {
		t.Fatalf("WriteExisting p2 = (%v, %v), want (true, nil)", found, err)
	}

	// Release dial and verify pending drain + cleanup.
	close(dialBlock)
	<-done

	deadline := time.Now().Add(time.Second)
	for table.Len() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := table.Len(); got != 0 {
		t.Fatalf("expected table.Len() == 0 after exit, got %d", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 || received[0] != "p0" || received[1] != "p1" {
		t.Fatalf("unexpected drained packets: %v", received)
	}

	// Verify dial limit when dial slot is busy.
	table2 := NewAsyncUDPTable[string](2, 1, 2, time.Minute)
	block2 := make(chan struct{})
	started2 := make(chan struct{})
	err = table2.Start("a", nil, func() (net.Conn, error) {
		close(started2)
		<-block2
		return nil, errors.New("fail")
	}, nil, nil)
	if err != nil {
		t.Fatalf("Start a failed: %v", err)
	}
	<-started2
	if err := table2.Start("b", nil, func() (net.Conn, error) { return nil, errors.New("unexpected") }, nil, nil); !errors.Is(err, ErrUDPDialLimit) {
		t.Fatalf("expected ErrUDPDialLimit, got %v", err)
	}
	close(block2)
}
