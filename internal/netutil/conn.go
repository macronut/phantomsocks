package netutil

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"syscall"
	"time"
)

// AcceptWithBackoff accepts a connection from ln, retrying transient errors with
// 5ms..1s exponential backoff until Accept succeeds, ln is closed (net.ErrClosed),
// or stop returns true.
func AcceptWithBackoff(ln net.Listener, stop func() bool, onErr func(error, time.Duration)) (net.Conn, error) {
	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, net.ErrClosed) || (stop != nil && stop()) {
			return nil, err
		}
		if backoff == 0 {
			backoff = 5 * time.Millisecond
		} else {
			backoff = min(backoff*2, time.Second)
		}
		if onErr != nil {
			onErr(err, backoff)
		}
		time.Sleep(backoff)
	}
}

// Copy transfers data from src to dst, preserving ReaderFrom/WriterTo zero-copy
// paths (such as splice(2) on *net.TCPConn) and otherwise reusing copyBufPool.
func Copy(dst io.Writer, src io.Reader) (int64, error) {
	if _, ok := dst.(io.ReaderFrom); ok {
		return io.Copy(dst, src)
	}
	if _, ok := src.(io.WriterTo); ok {
		return io.Copy(dst, src)
	}
	bufPtr := GetCopyBuf()
	defer PutCopyBuf(bufPtr)
	return io.CopyBuffer(dst, src, *bufPtr)
}

func copyConn(dst, src net.Conn) error {
	_, err := Copy(dst, src)
	return err
}

// PrefixConn replays unread prefix bytes before delegating reads to Conn,
// releasing the prefix backing slice once drained and reusing copyBufPool.
type PrefixConn struct {
	net.Conn
	prefix []byte
}

// NewPrefixConn wraps conn so prefix is read before bytes from conn.
func NewPrefixConn(conn net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return conn
	}
	return &PrefixConn{Conn: conn, prefix: prefix}
}

func (c *PrefixConn) consume(n int) {
	c.prefix = c.prefix[n:]
	if len(c.prefix) == 0 {
		c.prefix = nil
	}
}

// Read returns buffered prefix bytes before reading from the underlying connection.
func (c *PrefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.consume(n)
		return n, nil
	}
	return c.Conn.Read(p)
}

// WriteTo writes any remaining prefix bytes, then copies from Conn via Copy.
func (c *PrefixConn) WriteTo(w io.Writer) (int64, error) {
	var written int64
	if len(c.prefix) > 0 {
		n, err := w.Write(c.prefix)
		written += int64(n)
		c.consume(n)
		if err != nil {
			return written, err
		}
	}
	n, err := Copy(w, c.Conn)
	return written + n, err
}

// ReadFrom copies from r into Conn via Copy.
func (c *PrefixConn) ReadFrom(r io.Reader) (int64, error) {
	return Copy(c.Conn, r)
}

// SyscallConn forwards raw socket access to the underlying connection if supported.
func (c *PrefixConn) SyscallConn() (syscall.RawConn, error) {
	sc, ok := c.Conn.(syscall.Conn)
	if !ok {
		return nil, errors.New("underlying connection does not support SyscallConn")
	}
	return sc.SyscallConn()
}

// SetNoDelay forwards TCP_NODELAY configuration to the underlying connection if supported.
func (c *PrefixConn) SetNoDelay(noDelay bool) error {
	if nd, ok := c.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return nd.SetNoDelay(noDelay)
	}
	return nil
}

// Relay copies data bidirectionally between left and right until either side finishes.
func Relay(left, right net.Conn) error {
	errCh := make(chan error, 2)

	go func() {
		errCh <- copyConn(right, left)
	}()
	go func() {
		errCh <- copyConn(left, right)
	}()

	return <-errCh
}

// IsNormalError reports whether err is a transient network error worth retrying on another IP.
func IsNormalError(err error) bool {
	opErr, ok := errors.AsType[*net.OpError](err)
	if !ok {
		return false
	}
	if sysErr, ok := errors.AsType[*os.SyscallError](opErr.Err); ok {
		return errors.Is(sysErr.Err, syscall.ETIMEDOUT) ||
			errors.Is(sysErr.Err, syscall.ECONNREFUSED) ||
			errors.Is(sysErr.Err, syscall.ECONNRESET)
	}
	return true
}

// FakePayload builds a fake copy of header, randomizing either the whole buffer or
// the host span [offset:offset+length], and returns the suggested split cut offset.
func FakePayload(header []byte, offset, length int, randomize bool) ([]byte, int) {
	if offset == 0 {
		length = len(header)
		randomize = true
	}

	fakePayload := bytes.Clone(header)

	cut := offset + length/2
	if !randomize {
		minDot := offset + length
		maxDot := offset
		for i := offset; i < offset+length; i++ {
			if fakePayload[i] == '.' {
				minDot = min(minDot, i)
				maxDot = max(maxDot, i)
			}
		}
		if minDot == maxDot {
			minDot = offset
		}

		cut = (minDot + maxDot) / 2
		if randomDomain(fakePayload[offset : offset+length]) {
			return fakePayload, cut
		}
	}
	// No valid same-length replacement: use opaque bytes instead of a fake hostname.
	if _, err := rand.Read(fakePayload); err != nil {
		slog.Error("generate fake payload failed", "err", err)
	}

	return fakePayload, cut
}
