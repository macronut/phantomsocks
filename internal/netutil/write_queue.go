package netutil

import (
	"bufio"
	"errors"
	"net"
	"sync"
	"time"
)

// ErrWriteStreamClosed signals to FrameWriteQueue that a single logical stream
// was closed before its queued write ran; the caller receives net.ErrClosed
// while the underlying transport remains open.
var ErrWriteStreamClosed = errors.New("stream closed")

const (
	defaultWriteQueueBatch   = 64
	defaultWriteQueueMaxCtrl = 4096
	defaultWriteQueueDataCap = 128
)

type writeQueueOp struct {
	fn   func() error
	done chan error
}

// FrameWriteQueueConfig configures a FrameWriteQueue.
type FrameWriteQueueConfig struct {
	Conn         net.Conn
	Writer       *bufio.Writer
	WriteTimeout time.Duration
	StopCh       <-chan struct{}
	OnError      func(error)
	ClosedError  func() error
	MaxBatch     int
	MaxCtrlQueue int
	DataCap      int
}

// FrameWriteQueue serializes prioritized control and data frame writes onto a
// buffered net.Conn with batching and per-batch write deadlines.
type FrameWriteQueue struct {
	conn         net.Conn
	bw           *bufio.Writer
	writeTimeout time.Duration
	stopCh       <-chan struct{}
	onError      func(error)
	closedError  func() error
	maxBatch     int
	maxCtrlQueue int

	ctrlMu     sync.Mutex
	ctrlQueue  []writeQueueOp
	ctrlNotify chan struct{}
	dataCh     chan writeQueueOp
	doneCh     chan struct{}
}

// NewFrameWriteQueue constructs a FrameWriteQueue ready for Run().
func NewFrameWriteQueue(cfg FrameWriteQueueConfig) *FrameWriteQueue {
	if cfg.MaxBatch <= 0 {
		cfg.MaxBatch = defaultWriteQueueBatch
	}
	if cfg.MaxCtrlQueue <= 0 {
		cfg.MaxCtrlQueue = defaultWriteQueueMaxCtrl
	}
	if cfg.DataCap <= 0 {
		cfg.DataCap = defaultWriteQueueDataCap
	}
	return &FrameWriteQueue{
		conn:         cfg.Conn,
		bw:           cfg.Writer,
		writeTimeout: cfg.WriteTimeout,
		stopCh:       cfg.StopCh,
		onError:      cfg.OnError,
		closedError:  cfg.ClosedError,
		maxBatch:     cfg.MaxBatch,
		maxCtrlQueue: cfg.MaxCtrlQueue,
		ctrlNotify:   make(chan struct{}, 1),
		dataCh:       make(chan writeQueueOp, cfg.DataCap),
		doneCh:       make(chan struct{}),
	}
}

// Done returns a channel that closes when Run exits.
func (q *FrameWriteQueue) Done() <-chan struct{} {
	return q.doneCh
}

func (q *FrameWriteQueue) closedErr() error {
	if q.closedError != nil {
		if err := q.closedError(); err != nil {
			return err
		}
	}
	return net.ErrClosed
}

func (q *FrameWriteQueue) fail(err error) {
	if q.onError != nil {
		q.onError(err)
	}
}

func (q *FrameWriteQueue) setDeadline() {
	if q.writeTimeout > 0 {
		_ = q.conn.SetWriteDeadline(time.Now().Add(q.writeTimeout))
	}
}

func (q *FrameWriteQueue) clearDeadline() {
	if q.writeTimeout > 0 {
		_ = q.conn.SetWriteDeadline(time.Time{})
	}
}

func notifyWriteOp(ch chan error, err error) {
	select {
	case ch <- err:
	default:
	}
}

// Run drains control and data writes until StopCh closes or a transport error occurs.
func (q *FrameWriteQueue) Run() {
	defer close(q.doneCh)
	var pending []chan error

	runOp := func(op writeQueueOp) error {
		err := op.fn()
		if errors.Is(err, ErrWriteStreamClosed) {
			if op.done != nil {
				notifyWriteOp(op.done, net.ErrClosed)
			}
			return nil
		}
		if op.done != nil {
			if err != nil {
				notifyWriteOp(op.done, err)
			} else {
				pending = append(pending, op.done)
			}
		}
		return err
	}

	failPending := func(err error, report bool) {
		q.clearDeadline()
		for _, ch := range pending {
			notifyWriteOp(ch, err)
		}
		if report {
			q.fail(err)
		}
	}

	flushBatch := func() error {
		if len(pending) == 0 && q.bw.Buffered() == 0 {
			q.clearDeadline()
			return nil
		}
		q.setDeadline()
		err := q.bw.Flush()
		q.clearDeadline()
		for _, ch := range pending {
			notifyWriteOp(ch, err)
		}
		clear(pending)
		pending = pending[:0]
		if err != nil {
			q.fail(err)
		}
		return err
	}

	for {
		select {
		case <-q.stopCh:
			return
		default:
		}

		op, ok := q.popCtrl()
		if !ok {
			select {
			case <-q.stopCh:
				return
			case <-q.ctrlNotify:
				if op, ok = q.popCtrl(); !ok {
					continue
				}
			case op = <-q.dataCh:
			}
		}

		q.setDeadline()
		if err := runOp(op); err != nil {
			failPending(err, true)
			return
		}

		for range q.maxBatch - 1 {
			select {
			case <-q.stopCh:
				failPending(q.closedErr(), false)
				return
			default:
			}
			next, ok := q.popCtrl()
			if !ok {
				select {
				case <-q.stopCh:
					failPending(q.closedErr(), false)
					return
				case <-q.ctrlNotify:
					next, ok = q.popCtrl()
				case next = <-q.dataCh:
					ok = true
				default:
				}
				if !ok {
					goto doFlush
				}
			}
			if err := runOp(next); err != nil {
				failPending(err, true)
				return
			}
		}

	doFlush:
		if err := flushBatch(); err != nil {
			return
		}
	}
}

func (q *FrameWriteQueue) pushCtrl(op writeQueueOp) bool {
	q.ctrlMu.Lock()
	if len(q.ctrlQueue) >= q.maxCtrlQueue {
		q.ctrlMu.Unlock()
		q.fail(errors.New("control queue overflow"))
		return false
	}
	q.ctrlQueue = append(q.ctrlQueue, op)
	q.ctrlMu.Unlock()
	select {
	case q.ctrlNotify <- struct{}{}:
	default:
	}
	return true
}

func (q *FrameWriteQueue) popCtrl() (writeQueueOp, bool) {
	q.ctrlMu.Lock()
	if len(q.ctrlQueue) == 0 {
		q.ctrlMu.Unlock()
		return writeQueueOp{}, false
	}
	op := q.ctrlQueue[0]
	var zero writeQueueOp
	q.ctrlQueue[0] = zero
	q.ctrlQueue = q.ctrlQueue[1:]
	if len(q.ctrlQueue) == 0 {
		q.ctrlQueue = nil
	}
	q.ctrlMu.Unlock()
	return op, true
}

// EnqueueSync enqueues fn and waits until the batch containing it flushes.
func (q *FrameWriteQueue) EnqueueSync(fn func() error, ctrl bool) error {
	select {
	case <-q.stopCh:
		return q.closedErr()
	case <-q.doneCh:
		return q.closedErr()
	default:
	}
	done := make(chan error, 1)
	op := writeQueueOp{fn: fn, done: done}
	if ctrl {
		if !q.pushCtrl(op) {
			return q.closedErr()
		}
	} else {
		select {
		case q.dataCh <- op:
		case <-q.stopCh:
			return q.closedErr()
		case <-q.doneCh:
			return q.closedErr()
		}
	}
	select {
	case err := <-done:
		return err
	case <-q.doneCh:
		return q.closedErr()
	}
}

// EnqueueCtrl enqueues a control write with an optional completion channel.
// It returns false if the control queue is full or StopCh is already closed.
func (q *FrameWriteQueue) EnqueueCtrl(fn func() error, done chan error) bool {
	select {
	case <-q.stopCh:
		return false
	default:
	}
	return q.pushCtrl(writeQueueOp{fn: fn, done: done})
}

// EnqueueCtrlAsync enqueues a control write without waiting for flush.
func (q *FrameWriteQueue) EnqueueCtrlAsync(fn func() error) {
	q.EnqueueCtrl(fn, nil)
}
