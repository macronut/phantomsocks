package netutil

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	// UDPBufferSize accommodates a maximum 65535-byte UDP payload plus proxy/capsule headers.
	UDPBufferSize = 65535 + 1500
	// CopyBufferSize matches io.Copy's default 32 KiB buffer size.
	CopyBufferSize = 32 * 1024
)

var (
	udpBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, UDPBufferSize)
			return &b
		},
	}
	copyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, CopyBufferSize)
			return &b
		},
	}
)

// GetUDPBuf returns a pooled byte slice of length UDPBufferSize.
func GetUDPBuf() *[]byte {
	return udpBufPool.Get().(*[]byte)
}

// PutUDPBuf returns a buffer previously obtained from GetUDPBuf to the pool.
func PutUDPBuf(p *[]byte) {
	if p == nil || cap(*p) < UDPBufferSize {
		return
	}
	*p = (*p)[:UDPBufferSize]
	udpBufPool.Put(p)
}

// GetCopyBuf returns a pooled 32 KiB byte slice for io.CopyBuffer.
func GetCopyBuf() *[]byte {
	return copyBufPool.Get().(*[]byte)
}

// PutCopyBuf returns a buffer previously obtained from GetCopyBuf to the pool.
func PutCopyBuf(p *[]byte) {
	if p == nil || cap(*p) < CopyBufferSize {
		return
	}
	*p = (*p)[:CopyBufferSize]
	copyBufPool.Put(p)
}

// DeadlineThrottler rate-limits SetReadDeadline calls on high-PPS connections
// so runtime netpoller/timer locks are not touched on every packet.
type DeadlineThrottler struct {
	lastNano atomic.Int64
	interval int64
	timeout  time.Duration
}

// NewDeadlineThrottler creates a throttler that extends deadlines by timeout,
// refreshing at most once per min(timeout/4, 2s).
func NewDeadlineThrottler(timeout time.Duration) DeadlineThrottler {
	interval := timeout / 4
	if interval > 2*time.Second {
		interval = 2 * time.Second
	}
	return DeadlineThrottler{
		interval: int64(interval),
		timeout:  timeout,
	}
}

var monotonicEpoch = time.Now()

func monotonicNano(now time.Time) int64 {
	return now.Sub(monotonicEpoch).Nanoseconds() + 1
}

// ForceRead unconditionally sets conn's read deadline and records the timestamp.
func (t *DeadlineThrottler) ForceRead(conn interface{ SetReadDeadline(time.Time) error }) error {
	if t.timeout <= 0 {
		return nil
	}
	now := time.Now()
	t.lastNano.Store(monotonicNano(now))
	return conn.SetReadDeadline(now.Add(t.timeout))
}

// RefreshRead extends conn's read deadline if at least interval has elapsed since
// the last update. Safe for concurrent calls from multiple goroutines.
func (t *DeadlineThrottler) RefreshRead(conn interface{ SetReadDeadline(time.Time) error }) error {
	if t.timeout <= 0 {
		return nil
	}
	now := time.Now()
	nowNano := monotonicNano(now)
	last := t.lastNano.Load()
	if last != 0 && nowNano-last < t.interval {
		return nil
	}
	if !t.lastNano.CompareAndSwap(last, nowNano) {
		return nil
	}
	return conn.SetReadDeadline(now.Add(t.timeout))
}
