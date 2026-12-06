package netutil

import (
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"os"
	"syscall"
)

// DomainBytes is the alphabet used when randomizing fake domain labels.
const DomainBytes = "abcdefghijklmnopqrstuvwxyz0123456789-"

// Relay copies data bidirectionally between left and right until either side finishes.
func Relay(left, right net.Conn) error {
	errCh := make(chan error, 2)

	go func() {
		_, err := io.Copy(right, left)
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(left, right)
		errCh <- err
	}()

	return <-errCh
}

// IsAddressInUse reports whether err wraps syscall.EADDRINUSE.
func IsAddressInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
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
	if randomize {
		if _, err := rand.Read(fakePayload); err != nil {
			slog.Error("generate fake payload failed", "err", err)
		}
	} else {
		minDot := offset + length
		maxDot := offset
		for i := offset; i < offset+length; i++ {
			if fakePayload[i] == '.' {
				minDot = min(minDot, i)
				maxDot = max(maxDot, i)
			} else {
				fakePayload[i] = DomainBytes[mathrand.IntN(len(DomainBytes))]
			}
		}
		if minDot == maxDot {
			minDot = offset
		}

		cut = (minDot + maxDot) / 2
	}

	return fakePayload, cut
}
