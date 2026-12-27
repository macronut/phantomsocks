//go:build masque

package masque

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type h2Listener struct {
	mu     sync.Mutex
	closed bool
	active map[net.Conn]bool
}

func (l *h2Listener) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for c := range l.active {
		c.Close()
	}
}

func (l *h2Listener) serve(ln net.Listener, pair tls.Certificate, h http.Handler) {
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}}
	for {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			raw.Close()
			return
		}
		if l.active == nil {
			l.active = make(map[net.Conn]bool)
		}
		l.active[raw] = true
		l.mu.Unlock()
		go func() {
			defer func() {
				raw.Close()
				l.mu.Lock()
				delete(l.active, raw)
				l.mu.Unlock()
			}()
			raw.SetDeadline(time.Now().Add(10 * time.Second))
			conn := tls.Server(raw, cfg)
			if conn.Handshake() != nil || conn.ConnectionState().NegotiatedProtocol != "h2" {
				return
			}
			var preface [len(http2.ClientPreface)]byte
			if _, err := io.ReadFull(conn, preface[:]); err != nil || string(preface[:]) != http2.ClientPreface {
				return
			}
			// Keep the 10s read deadline until the first stream opens, but clear the
			// handshake write deadline because writeLoop manages write timeouts.
			raw.SetWriteDeadline(time.Time{})
			bw := bufio.NewWriterSize(conn, 32768)
			fr := http2.NewFramer(bw, bufio.NewReaderSize(conn, 32768))
			fr.SetMaxReadFrameSize(h2DefaultMaxFrameSize)
			fr.SetReuseFrames()
			fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
			fr.MaxHeaderListSize = 32768
			c := &h2Session{
				h2Frames: h2Frames{bw: bw, fr: fr}, conn: conn, handler: h,
				streams: make(map[uint32]*h2Exchange),
				initial: h2DefaultWindowSize, send: h2DefaultWindowSize, recv: h2InboundConnWindow,
				ctrlNotify: make(chan struct{}, 1),
				dataCh:     make(chan h2WriteOp, 128),
				writeDone:  make(chan struct{}),
			}
			c.ready.L = &c.mu
			c.run()
		}()
	}
}

const (
	h2InboundStreams    = 64
	h2InboundWindow     = 1 << 20
	h2InboundConnWindow = 4 << 20
	h2MaxWindow         = 1<<31 - 1
)

type h2WriteOp struct {
	fn   func() error
	done chan error
}

// The frame reader owns the highest stream ID. Writers reserve both
// connection and stream credit under mu before enqueueing frame writes.
type h2Session struct {
	h2Frames
	conn                *tls.Conn
	handler             http.Handler
	last                uint32
	mu                  sync.Mutex
	ready               sync.Cond
	streams             map[uint32]*h2Exchange
	handlers            int // Includes reset streams until their handlers return.
	initial, send, recv int64

	ctrlMu     sync.Mutex
	ctrlQueue  []h2WriteOp
	ctrlNotify chan struct{}
	dataCh     chan h2WriteOp
	writeDone  chan struct{}
	closeOnce  sync.Once
	closedCh   chan struct{}
}

var errH2StreamClosed = errors.New("h2 stream closed")

type h2Exchange struct {
	c                    *h2Session
	id                   uint32
	header               http.Header
	pipe                 *h2StreamPipe
	cancel               context.CancelFunc
	writeMu              sync.Mutex
	send, recv, consumed int64
	responded            bool
	writeAborted         bool
	closed               atomic.Bool
}

func (c *h2Session) closeTransport() {
	c.closeOnce.Do(func() {
		if c.closedCh != nil {
			close(c.closedCh)
		}
		c.conn.NetConn().Close()
	})
}

func (c *h2Session) writeLoop() {
	defer close(c.writeDone)
	var pending []chan error
	const maxBatch = 64

	notify := func(ch chan error, err error) {
		select {
		case ch <- err:
		default:
		}
	}

	runOp := func(op h2WriteOp) error {
		err := op.fn()
		if errors.Is(err, errH2StreamClosed) {
			if op.done != nil {
				notify(op.done, net.ErrClosed)
			}
			return nil
		}
		if op.done != nil {
			if err != nil {
				notify(op.done, err)
			} else {
				pending = append(pending, op.done)
			}
		}
		return err
	}

	flushBatch := func() error {
		if len(pending) == 0 && c.bw.Buffered() == 0 {
			_ = c.conn.SetWriteDeadline(time.Time{})
			return nil
		}
		_ = c.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		err := c.bw.Flush()
		_ = c.conn.SetWriteDeadline(time.Time{})
		for _, ch := range pending {
			notify(ch, err)
		}
		clear(pending)
		pending = pending[:0]
		if err != nil {
			c.closeTransport()
		}
		return err
	}

	for {
		select {
		case <-c.closedCh:
			return
		default:
		}

		op, ok := c.popCtrl()
		if !ok {
			select {
			case <-c.closedCh:
				return
			case <-c.ctrlNotify:
				if op, ok = c.popCtrl(); !ok {
					continue
				}
			case op = <-c.dataCh:
			}
		}

		// Set a fresh write deadline before writing into bufio.Writer in case a
		// large batch triggers an implicit flush before flushBatch runs.
		_ = c.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := runOp(op); err != nil {
			_ = c.conn.SetWriteDeadline(time.Time{})
			for _, ch := range pending {
				notify(ch, err)
			}
			c.closeTransport()
			return
		}

		for range maxBatch - 1 {
			select {
			case <-c.closedCh:
				_ = c.conn.SetWriteDeadline(time.Time{})
				for _, ch := range pending {
					notify(ch, net.ErrClosed)
				}
				return
			default:
			}
			next, ok := c.popCtrl()
			if !ok {
				select {
				case <-c.closedCh:
					_ = c.conn.SetWriteDeadline(time.Time{})
					for _, ch := range pending {
						notify(ch, net.ErrClosed)
					}
					return
				case <-c.ctrlNotify:
					next, ok = c.popCtrl()
				case next = <-c.dataCh:
					ok = true
				default:
				}
				if !ok {
					goto doFlush
				}
			}
			if err := runOp(next); err != nil {
				_ = c.conn.SetWriteDeadline(time.Time{})
				for _, ch := range pending {
					notify(ch, err)
				}
				c.closeTransport()
				return
			}
		}

	doFlush:
		if err := flushBatch(); err != nil {
			return
		}
	}
}

const maxH2CtrlQueue = 4096

func (c *h2Session) pushCtrl(op h2WriteOp) bool {
	c.ctrlMu.Lock()
	if len(c.ctrlQueue) >= maxH2CtrlQueue {
		c.ctrlMu.Unlock()
		c.closeTransport()
		return false
	}
	c.ctrlQueue = append(c.ctrlQueue, op)
	c.ctrlMu.Unlock()
	select {
	case c.ctrlNotify <- struct{}{}:
	default:
	}
	return true
}

func (c *h2Session) popCtrl() (h2WriteOp, bool) {
	c.ctrlMu.Lock()
	if len(c.ctrlQueue) == 0 {
		c.ctrlMu.Unlock()
		return h2WriteOp{}, false
	}
	op := c.ctrlQueue[0]
	var zero h2WriteOp
	c.ctrlQueue[0] = zero
	c.ctrlQueue = c.ctrlQueue[1:]
	if len(c.ctrlQueue) == 0 {
		c.ctrlQueue = nil
	}
	c.ctrlMu.Unlock()
	return op, true
}

func (c *h2Session) emitSync(fn func() error, ctrl bool) error {
	select {
	case <-c.closedCh:
		return net.ErrClosed
	default:
	}
	done := make(chan error, 1)
	op := h2WriteOp{fn: fn, done: done}
	if ctrl {
		if !c.pushCtrl(op) {
			return net.ErrClosed
		}
	} else {
		select {
		case c.dataCh <- op:
		case <-c.closedCh:
			return net.ErrClosed
		}
	}
	select {
	case err := <-done:
		return err
	case <-c.writeDone:
		return net.ErrClosed
	}
}

func (c *h2Session) emitAsync(fn func() error) {
	select {
	case <-c.closedCh:
		return
	default:
	}
	c.pushCtrl(h2WriteOp{fn: fn})
}

func (c *h2Session) run() {
	c.closedCh = make(chan struct{})
	go c.writeLoop()
	defer func() {
		c.closeTransport()
		<-c.writeDone
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, x := range c.streams {
			x.detach()
		}
	}()
	if c.emitSync(func() error {
		if err := c.fr.WriteSettings(
			http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1},
			http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: h2InboundStreams},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2InboundWindow},
			http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: 32768},
		); err != nil {
			return err
		}
		if diff := h2InboundConnWindow - h2DefaultWindowSize; diff > 0 {
			return c.fr.WriteWindowUpdate(0, uint32(diff))
		}
		return nil
	}, true) != nil {
		return
	}
	for first := true; ; first = false {
		f, err := c.fr.ReadFrame()
		if err != nil {
			return
		}
		if first {
			if sf, ok := f.(*http2.SettingsFrame); !ok || sf.IsAck() {
				return
			}
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			c.mu.Lock()
			err = f.ForeachSetting(func(s http2.Setting) error {
				if err := s.Valid(); err != nil {
					return err
				}
				if s.ID == http2.SettingInitialWindowSize {
					for _, x := range c.streams {
						x.send += int64(s.Val) - c.initial
						if x.send > h2MaxWindow {
							return http2.ConnectionError(http2.ErrCodeFlowControl)
						}
					}
					c.initial = int64(s.Val)
				}
				return nil
			})
			c.ready.Broadcast()
			c.mu.Unlock()
			if err != nil {
				return
			}
			c.emitAsync(c.fr.WriteSettingsAck)
		case *http2.PingFrame:
			if !f.IsAck() {
				pingData := f.Data
				c.emitAsync(func() error { return c.fr.WritePing(true, pingData) })
			}
		case *http2.WindowUpdateFrame:
			c.mu.Lock()
			var win *int64
			if f.StreamID == 0 {
				win = &c.send
			} else if x := c.streams[f.StreamID]; x != nil {
				win = &x.send
			}
			if win != nil {
				*win += int64(f.Increment)
				if *win > h2MaxWindow {
					c.mu.Unlock()
					return
				}
			}
			c.ready.Broadcast()
			c.mu.Unlock()
		case *http2.MetaHeadersFrame:
			if !c.open(f) {
				return
			}
		case *http2.DataFrame:
			if !c.data(f) {
				return
			}
		case *http2.RSTStreamFrame:
			c.mu.Lock()
			if x := c.streams[f.StreamID]; x != nil {
				x.detach()
			}
			c.mu.Unlock()
		case *http2.GoAwayFrame, *http2.PushPromiseFrame:
			return
		}
	}
}

func (c *h2Session) open(f *http2.MetaHeadersFrame) bool {
	id := f.StreamID
	if id%2 == 0 || id <= c.last {
		return false
	}
	c.last = id
	reject := func(code http2.ErrCode) bool {
		c.emitAsync(func() error { return c.fr.WriteRSTStream(id, code) })
		return true
	}
	path := f.PseudoValue("path")
	u, err := url.ParseRequestURI(path)
	if err != nil || !strings.HasPrefix(path, "/") || f.Truncated || f.StreamEnded() ||
		f.PseudoValue("method") != "CONNECT" || f.PseudoValue("scheme") != "https" ||
		f.PseudoValue("authority") == "" || f.PseudoValue("protocol") == "" {
		return reject(http2.ErrCodeProtocol)
	}
	hdr := make(http.Header)
	for _, hf := range f.RegularFields() {
		switch hf.Name {
		case "connection", "transfer-encoding", "upgrade", "proxy-connection", "keep-alive":
			return reject(http2.ErrCodeProtocol)
		}
		hdr.Add(hf.Name, hf.Value)
	}
	hdr.Set(":protocol", f.PseudoValue("protocol"))
	c.mu.Lock()
	if c.handlers >= h2InboundStreams {
		c.mu.Unlock()
		return reject(http2.ErrCodeRefusedStream)
	}
	ctx, cancel := context.WithCancel(context.Background())
	x := &h2Exchange{
		c: c, id: id, header: make(http.Header), pipe: newH2StreamPipe(),
		cancel: cancel,
		send: c.initial, recv: h2InboundWindow,
	}
	c.streams[id] = x
	c.handlers++
	c.conn.SetReadDeadline(time.Time{})
	c.mu.Unlock()
	state := c.conn.ConnectionState()
	req := &http.Request{
		Method: http.MethodConnect, Host: f.PseudoValue("authority"), Header: hdr,
		URL: u, RequestURI: path, Proto: "HTTP/2.0", ProtoMajor: 2,
		TLS: &state, RemoteAddr: c.conn.RemoteAddr().String(),
		Body: io.NopCloser(x), ContentLength: -1,
	}
	go func() {
		defer x.finish()
		c.handler.ServeHTTP(x, req.WithContext(ctx))
	}()
	return true
}

// Return connection credit promptly so a slow tunnel can't block other
// streams. Stream credit is returned only as the capsule parser consumes it.
func (c *h2Session) data(f *http2.DataFrame) bool {
	n := int64(f.Header().Length)
	if f.StreamID > c.last || n > c.recv {
		return false
	}
	c.recv -= n
	c.mu.Lock()
	x := c.streams[f.StreamID]
	if x != nil {
		x.recv -= n
		if x.recv < 0 {
			c.mu.Unlock()
			return false
		}
	}
	c.mu.Unlock()
	if x != nil {
		if len(f.Data()) > 0 {
			// A concurrent handler return may have already closed this stream.
			_ = x.pipe.push(f.Data())
		}
		if pad := n - int64(len(f.Data())); pad > 0 {
			x.credit(pad)
		}
		if f.StreamEnded() {
			x.pipe.closeWithError(nil)
		}
	}
	if c.recv < h2InboundConnWindow/2 {
		delta := h2InboundConnWindow - c.recv
		c.recv += delta
		inc := uint32(delta)
		c.emitAsync(func() error { return c.fr.WriteWindowUpdate(0, inc) })
	}
	return true
}

func (x *h2Exchange) credit(n int64) {
	c := x.c
	c.mu.Lock()
	if c.streams[x.id] != x {
		c.mu.Unlock()
		return
	}
	x.consumed += n
	if x.consumed < h2InboundWindow/2 {
		c.mu.Unlock()
		return
	}
	delta := x.consumed
	x.consumed = 0
	x.recv += delta
	c.mu.Unlock()
	inc := uint32(delta)
	c.emitAsync(func() error { return c.fr.WriteWindowUpdate(x.id, inc) })
}

func (x *h2Exchange) Read(p []byte) (int, error) {
	n, err := x.pipe.Read(p)
	if n > 0 {
		x.credit(int64(n))
	}
	return n, err
}

// detach is called with the session lock held, including on peer reset.
func (x *h2Exchange) detach() {
	x.closed.Store(true)
	delete(x.c.streams, x.id)
	if len(x.c.streams) == 0 {
		x.c.conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
	}
	x.cancel()
	x.pipe.closeWithError(net.ErrClosed)
	x.c.ready.Broadcast()
}

func (x *h2Exchange) abortWrite() {
	x.closed.Store(true)
	x.c.mu.Lock()
	x.writeAborted = true
	x.c.ready.Broadcast()
	x.c.mu.Unlock()
}

func (x *h2Exchange) finish() {
	c := x.c
	c.mu.Lock()
	c.handlers--
	if c.streams[x.id] != x {
		c.mu.Unlock()
		return
	}
	x.detach()
	c.mu.Unlock()
	c.emitAsync(func() error { return c.fr.WriteData(x.id, true, nil) })
}

func (x *h2Exchange) Header() http.Header { return x.header }
func (x *h2Exchange) Flush()              {} // Every HEADERS and DATA frame is flushed by writeLoop.
func (x *h2Exchange) WriteHeader(code int) {
	x.writeMu.Lock()
	defer x.writeMu.Unlock()
	x.writeHeaderLocked(code)
}

func (x *h2Exchange) writeHeaderLocked(code int) {
	if x.responded {
		return
	}
	x.responded = true
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	// A fresh block must not depend on another stream's HPACK state.
	enc.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(code), Sensitive: true})
	for k, vs := range x.header {
		for _, v := range vs {
			enc.WriteField(hpack.HeaderField{Name: strings.ToLower(k), Value: v, Sensitive: true})
		}
	}
	frag := block.Bytes()
	_ = x.c.emitSync(func() error {
		return x.c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: x.id, BlockFragment: frag, EndHeaders: true})
	}, true)
}

func (x *h2Exchange) Write(p []byte) (int, error) {
	x.writeMu.Lock()
	defer x.writeMu.Unlock()
	if !x.responded {
		x.writeHeaderLocked(200)
	}
	c := x.c
	written := 0
	for len(p) > 0 {
		c.mu.Lock()
		for c.streams[x.id] == x && !x.writeAborted && (c.send <= 0 || x.send <= 0) {
			c.ready.Wait()
		}
		if c.streams[x.id] != x || x.writeAborted {
			c.mu.Unlock()
			return written, net.ErrClosed
		}
		n := int(min(c.send, x.send, int64(len(p)), int64(h2DefaultMaxFrameSize)))
		c.send -= int64(n)
		x.send -= int64(n)
		c.mu.Unlock()
		chunk := p[:n]
		if err := c.emitSync(func() error {
			if x.closed.Load() {
				c.mu.Lock()
				c.send += int64(n)
				c.ready.Broadcast()
				c.mu.Unlock()
				return errH2StreamClosed
			}
			return c.fr.WriteData(x.id, false, chunk)
		}, false); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}
