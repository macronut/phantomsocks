package netutil

import (
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"syscall"
)

func copyConn(dst, src net.Conn) error {
	// Let io.Copy use ReaderFrom/WriterTo (e.g. Linux splice(2) on *net.TCPConn) when available;
	// otherwise reuse a pooled 32 KiB buffer to avoid per-connection allocations.
	if _, ok := dst.(io.ReaderFrom); ok {
		_, err := io.Copy(dst, src)
		return err
	}
	if _, ok := src.(io.WriterTo); ok {
		_, err := io.Copy(dst, src)
		return err
	}
	bufPtr := GetCopyBuf()
	defer PutCopyBuf(bufPtr)
	_, err := io.CopyBuffer(dst, src, *bufPtr)
	return err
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

	fakePayLen := len(header)
	fakePayload := make([]byte, fakePayLen)
	copy(fakePayload, header[:fakePayLen])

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
