package portmap

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
)

type transientErrListener struct {
	calls atomic.Int32
}

func (l *transientErrListener) Accept() (net.Conn, error) {
	n := l.calls.Add(1)
	switch n {
	case 1, 2:
		return nil, errors.New("temporary EMFILE")
	default:
		return nil, net.ErrClosed
	}
}

func (l *transientErrListener) Close() error   { return nil }
func (l *transientErrListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestServeTCPListenerRetriesTransientAcceptErrors(t *testing.T) {
	ln := &transientErrListener{}
	err := serveTCPListener(ln, []string{"127.0.0.1:80"}, "")
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after transient retries, got %v", err)
	}
	if got := ln.calls.Load(); got != 3 {
		t.Fatalf("expected 3 Accept calls (2 transient + 1 closed), got %d", got)
	}
}
