package netutil

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"time"
)

var (
	// ErrUDPSessionLimit is returned when an AsyncUDPTable reaches maxSessions.
	ErrUDPSessionLimit = errors.New("UDP session limit reached")
	// ErrUDPDialLimit is returned when all async dial worker slots are busy.
	ErrUDPDialLimit = errors.New("UDP dial concurrency limit reached")
)

// AsyncUDPSession buffers outbound datagrams while an asynchronous dial and
// protocol handshake run, then forwards directly once activated.
type AsyncUDPSession struct {
	Deadline DeadlineThrottler

	mu      sync.Mutex
	ready   bool
	closed  bool
	pending [][]byte
	writeFn func([]byte) error
}

// EnqueueOrWrite queues data while dialing or writes directly once ready.
func (s *AsyncUDPSession) EnqueueOrWrite(data []byte, maxQueued int) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if !s.ready {
		if len(s.pending) < maxQueued {
			s.pending = append(s.pending, bytes.Clone(data))
		}
		s.mu.Unlock()
		return nil
	}
	writeFn := s.writeFn
	s.mu.Unlock()
	return writeFn(data)
}

func (s *AsyncUDPSession) activate(writeFn func([]byte) error) error {
	s.mu.Lock()
	s.writeFn = writeFn
	s.mu.Unlock()
	for {
		s.mu.Lock()
		if len(s.pending) == 0 {
			s.ready = true
			s.mu.Unlock()
			return nil
		}
		queued := s.pending
		s.pending = nil
		s.mu.Unlock()
		for _, pkt := range queued {
			if err := writeFn(pkt); err != nil {
				return err
			}
		}
	}
}

func (s *AsyncUDPSession) markClosed() {
	s.mu.Lock()
	s.closed = true
	s.pending = nil
	s.mu.Unlock()
}

// AsyncUDPTable coordinates keyed async-dialed UDP relay sessions with session
// count, dial concurrency, and per-session pending queue bounds.
type AsyncUDPTable[K comparable] struct {
	maxSessions int
	maxQueued   int
	idleTimeout time.Duration
	dialSem     chan struct{}

	mu       sync.RWMutex
	sessions map[K]*AsyncUDPSession
}

// NewAsyncUDPTable constructs a bounded async UDP session table.
func NewAsyncUDPTable[K comparable](maxSessions, maxDialWorkers, maxQueued int, idleTimeout time.Duration) *AsyncUDPTable[K] {
	return &AsyncUDPTable[K]{
		maxSessions: maxSessions,
		maxQueued:   maxQueued,
		idleTimeout: idleTimeout,
		dialSem:     make(chan struct{}, maxDialWorkers),
		sessions:    make(map[K]*AsyncUDPSession),
	}
}

// Len returns the number of active or dialing sessions.
func (t *AsyncUDPTable[K]) Len() int {
	t.mu.RLock()
	n := len(t.sessions)
	t.mu.RUnlock()
	return n
}

// WriteExisting forwards data to an existing session for key, if present.
// When found is true and the session is already ready, its read deadline is refreshed.
func (t *AsyncUDPTable[K]) WriteExisting(key K, data []byte) (found bool, err error) {
	t.mu.RLock()
	sess, ok := t.sessions[key]
	t.mu.RUnlock()
	if !ok {
		return false, nil
	}
	return true, sess.EnqueueOrWrite(data, t.maxQueued)
}

// Start registers a new session for key and launches a goroutine to run dial,
// optional setup (returning the outbound write function; nil defaults to conn.Write
// with read-deadline refresh), pending drain, and serve.
func (t *AsyncUDPTable[K]) Start(
	key K,
	prequeued [][]byte,
	dial func() (net.Conn, error),
	setup func(net.Conn) (func([]byte) error, error),
	serve func(*AsyncUDPSession, net.Conn),
) error {
	sess := &AsyncUDPSession{
		Deadline: NewDeadlineThrottler(t.idleTimeout),
		pending:  prequeued,
	}

	t.mu.Lock()
	if existing, ok := t.sessions[key]; ok {
		t.mu.Unlock()
		for _, pkt := range prequeued {
			_ = existing.EnqueueOrWrite(pkt, t.maxQueued)
		}
		return nil
	}
	if len(t.sessions) >= t.maxSessions {
		t.mu.Unlock()
		return ErrUDPSessionLimit
	}
	t.sessions[key] = sess
	t.mu.Unlock()

	select {
	case t.dialSem <- struct{}{}:
	default:
		t.deleteIfSame(key, sess)
		return ErrUDPDialLimit
	}

	go func() {
		defer func() {
			sess.markClosed()
			t.deleteIfSame(key, sess)
		}()

		conn, err := dial()
		<-t.dialSem
		if err != nil {
			return
		}
		defer conn.Close()

		var writeFn func([]byte) error
		if setup != nil {
			writeFn, err = setup(conn)
			if err != nil {
				return
			}
		} else {
			writeFn = func(p []byte) error {
				_, werr := conn.Write(p)
				return werr
			}
		}
		wrappedWrite := func(p []byte) error {
			if werr := writeFn(p); werr != nil {
				return werr
			}
			_ = sess.Deadline.RefreshRead(conn)
			return nil
		}
		if err := sess.activate(wrappedWrite); err != nil {
			return
		}
		serve(sess, conn)
	}()
	return nil
}

func (t *AsyncUDPTable[K]) deleteIfSame(key K, sess *AsyncUDPSession) {
	t.mu.Lock()
	if cur, ok := t.sessions[key]; ok && cur == sess {
		delete(t.sessions, key)
	}
	t.mu.Unlock()
}
