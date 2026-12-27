package netutil

import (
	"bufio"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestFrameWriteQueuePriorityAndStreamClosed(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	stop := make(chan struct{})
	bw := bufio.NewWriterSize(c, 4096)
	var failed atomic.Bool
	q := NewFrameWriteQueue(FrameWriteQueueConfig{
		Conn:         c,
		Writer:       bw,
		WriteTimeout: time.Second,
		StopCh:       stop,
		OnError:      func(error) { failed.Store(true) },
	})
	go q.Run()

	// ErrWriteStreamClosed returns net.ErrClosed to caller without failing transport.
	if err := q.EnqueueSync(func() error { return ErrWriteStreamClosed }, false); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("stream closed err = %v, want net.ErrClosed", err)
	}
	if failed.Load() {
		t.Fatal("ErrWriteStreamClosed unexpectedly failed transport")
	}

	gotCh := make(chan string, 1)
	go func() {
		buf := make([]byte, 5)
		_, _ = io.ReadFull(s, buf)
		gotCh <- string(buf)
	}()

	if err := q.EnqueueSync(func() error {
		_, err := bw.WriteString("hello")
		return err
	}, false); err != nil {
		t.Fatalf("EnqueueSync failed: %v", err)
	}
	if got := <-gotCh; got != "hello" {
		t.Fatalf("received %q, want hello", got)
	}

	close(stop)
	select {
	case <-q.Done():
	case <-time.After(time.Second):
		t.Fatal("FrameWriteQueue.Run did not exit after stop")
	}
}
