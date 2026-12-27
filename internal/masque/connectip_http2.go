//go:build masque

package masque

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	h2ConnectIPStreamID     uint32 = 1
	h2WriteTimeout                 = 30 * time.Second
	h2DefaultWindowSize     int64  = 65535
	h2DefaultMaxFrameSize   uint32 = 16384
	h2RecvWindowSize        uint32 = 4 << 20
	h2WindowUpdateThreshold uint32 = 1 << 20
)

// h2StreamPipe is a bounded-by-HTTP/2-flow-control chunked byte queue connecting the
// HTTP/2 frame reader loop to readCapsules without retaining multi-MiB backing buffers.
type h2StreamPipe struct {
	mu          sync.Mutex
	cond        *sync.Cond
	chunks      [][]byte
	head        int
	buffered    int
	maxBuffered int
	closed      bool
	err         error
}

func newH2StreamPipe() *h2StreamPipe {
	p := &h2StreamPipe{maxBuffered: int(h2RecvWindowSize)}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *h2StreamPipe) push(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	cp := bytes.Clone(data)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return net.ErrClosed
	}
	if p.maxBuffered > 0 && p.buffered+len(cp) > p.maxBuffered {
		return http2.StreamError{StreamID: h2ConnectIPStreamID, Code: http2.ErrCodeFlowControl}
	}
	p.buffered += len(cp)
	p.chunks = append(p.chunks, cp)
	p.cond.Signal()
	return nil
}

func (p *h2StreamPipe) closeWithError(err error) {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		p.err = err
		if err != nil && !errors.Is(err, io.EOF) {
			p.chunks = nil
			p.head = 0
			p.buffered = 0
		}
		p.cond.Broadcast()
	}
	p.mu.Unlock()
}

func (p *h2StreamPipe) Read(dst []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.chunks) == 0 {
		if p.closed {
			if p.err != nil {
				return 0, p.err
			}
			return 0, io.EOF
		}
		p.cond.Wait()
	}
	n := 0
	for len(p.chunks) > 0 && n < len(dst) {
		cur := p.chunks[0][p.head:]
		copied := copy(dst[n:], cur)
		n += copied
		p.head += copied
		if p.head >= len(p.chunks[0]) {
			p.chunks[0] = nil
			p.chunks = p.chunks[1:]
			p.head = 0
		}
	}
	if len(p.chunks) == 0 {
		p.chunks = nil
	}
	p.buffered -= n
	return n, nil
}

type h2Frames struct {
	bw *bufio.Writer
	fr *http2.Framer

	writeMu sync.Mutex
}

// h2ConnectIPStream drives a single RFC 8441 Extended CONNECT (connect-ip) stream
// over an already-handshaked TLS HTTP/2 connection using http2.Framer + hpack.
type h2ConnectIPStream struct {
	rawConn net.Conn
	tlsConn net.Conn
	h2Frames
	sendMu           sync.Mutex
	sendCond         *sync.Cond
	connSendWin      int64
	streamSendWin    int64
	peerInitialWin   int64
	peerMaxFrameSize uint32
	closed           bool
	closeErr         error

	recvPipe *h2StreamPipe

	winMu              sync.Mutex
	connRecvConsumed   uint32
	streamRecvConsumed uint32
	pendingConnWin     uint32
	pendingStreamWin   uint32
	winUpdating        bool

	pingMu    sync.Mutex
	pingAckCh chan [8]byte
	pingSeq   uint64

	closeOnce sync.Once
	done      chan struct{}
}

func openH2ConnectIPStream(
	ctx context.Context,
	rawConn net.Conn,
	tlsConn net.Conn,
	targetURL *url.URL,
	authorization string,
	keepAlivePeriod time.Duration,
	pingTimeout time.Duration,
) (*h2ConnectIPStream, *http.Response, error) {
	bw := bufio.NewWriterSize(tlsConn, 32*1024)
	br := bufio.NewReaderSize(tlsConn, 32*1024)
	fr := http2.NewFramer(bw, br)
	fr.SetMaxReadFrameSize(1 << 20)
	fr.SetReuseFrames()
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)

	s := &h2ConnectIPStream{
		rawConn:          rawConn,
		tlsConn:          tlsConn,
		h2Frames:         h2Frames{bw: bw, fr: fr},
		connSendWin:      h2DefaultWindowSize,
		streamSendWin:    h2DefaultWindowSize,
		peerInitialWin:   h2DefaultWindowSize,
		peerMaxFrameSize: h2DefaultMaxFrameSize,
		recvPipe:         newH2StreamPipe(),
		pingAckCh:        make(chan [8]byte, 1),
		done:             make(chan struct{}),
	}
	s.sendCond = sync.NewCond(&s.sendMu)

	stopWatch := context.AfterFunc(ctx, func() {
		s.Close()
	})
	fail := func(err error) (*h2ConnectIPStream, *http.Response, error) {
		if !stopWatch() && ctx.Err() != nil {
			err = ctx.Err()
		}
		s.Close()
		return nil, nil, err
	}

	// 1. Send HTTP/2 client preface, initial SETTINGS, and connection WINDOW_UPDATE.
	if _, err := bw.WriteString(http2.ClientPreface); err != nil {
		return fail(fmt.Errorf("write HTTP/2 preface: %w", err))
	}
	if err := fr.WriteSettings(
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2RecvWindowSize},
		http2.Setting{ID: http2.SettingMaxFrameSize, Val: h2DefaultMaxFrameSize},
		http2.Setting{ID: http2.SettingEnablePush, Val: 0},
	); err != nil {
		return fail(fmt.Errorf("write HTTP/2 SETTINGS: %w", err))
	}
	if diff := h2RecvWindowSize - uint32(h2DefaultWindowSize); diff > 0 {
		if err := fr.WriteWindowUpdate(0, diff); err != nil {
			return fail(fmt.Errorf("write HTTP/2 initial WINDOW_UPDATE: %w", err))
		}
	}
	if err := bw.Flush(); err != nil {
		return fail(fmt.Errorf("flush HTTP/2 preface: %w", err))
	}

	// 2. Wait for server's initial SETTINGS and verify RFC 8441 SETTINGS_ENABLE_CONNECT_PROTOCOL.
	extConnectEnabled := false
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return fail(fmt.Errorf("read HTTP/2 initial SETTINGS: %w", err))
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			if err := f.ForeachSetting(func(setting http2.Setting) error {
				if err := setting.Valid(); err != nil {
					return err
				}
				switch setting.ID {
				case http2.SettingEnableConnectProtocol:
					extConnectEnabled = setting.Val == 1
				case http2.SettingMaxFrameSize:
					if setting.Val >= h2DefaultMaxFrameSize && setting.Val <= 16777215 {
						s.peerMaxFrameSize = setting.Val
					}
				case http2.SettingInitialWindowSize:
					delta := int64(setting.Val) - s.peerInitialWin
					if s.streamSendWin+delta > h2MaxWindow {
						return errors.New("connect-ip HTTP/2 stream send window overflow")
					}
					s.peerInitialWin = int64(setting.Val)
					s.streamSendWin += delta
				}
				return nil
			}); err != nil {
				return fail(fmt.Errorf("invalid HTTP/2 initial SETTINGS: %w", err))
			}
			if err := s.writeSettingsAck(); err != nil {
				return fail(fmt.Errorf("write HTTP/2 SETTINGS ACK: %w", err))
			}
			goto gotSettings
		case *http2.WindowUpdateFrame:
			if err := s.handleWindowUpdate(f); err != nil {
				return fail(err)
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				if err := s.writePingAck(f.Data); err != nil {
					return fail(err)
				}
			}
		case *http2.GoAwayFrame:
			return fail(fmt.Errorf("HTTP/2 server sent GOAWAY (%v) before SETTINGS", f.ErrCode))
		}
	}

gotSettings:
	if !extConnectEnabled {
		return fail(errors.New("connect-ip server does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441)"))
	}

	// 3. Send RFC 8441 Extended CONNECT HEADERS on stream 1.
	if err := s.writeConnectIPHeaders(targetURL, authorization); err != nil {
		return fail(fmt.Errorf("send connect-ip HTTP/2 HEADERS: %w", err))
	}

	// 4. Read frames until response HEADERS arrive on stream 1.
	var resp *http.Response
	for resp == nil {
		f, err := fr.ReadFrame()
		if err != nil {
			return fail(fmt.Errorf("read connect-ip HTTP/2 response: %w", err))
		}
		switch f := f.(type) {
		case *http2.MetaHeadersFrame:
			if f.StreamID != h2ConnectIPStreamID {
				continue
			}
			r, err := metaHeadersToResponse(f)
			if err != nil {
				return fail(err)
			}
			if r.StatusCode >= 100 && r.StatusCode < 200 {
				continue
			}
			resp = r
			if f.StreamEnded() {
				s.recvPipe.closeWithError(io.EOF)
			}
		case *http2.SettingsFrame:
			if err := s.handleSettings(f); err != nil {
				return fail(err)
			}
		case *http2.WindowUpdateFrame:
			if err := s.handleWindowUpdate(f); err != nil {
				return fail(err)
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				if err := s.writePingAck(f.Data); err != nil {
					return fail(err)
				}
			}
		case *http2.RSTStreamFrame:
			if f.StreamID == h2ConnectIPStreamID {
				return fail(fmt.Errorf("connect-ip HTTP/2 stream reset: %v", f.ErrCode))
			}
		case *http2.GoAwayFrame:
			return fail(fmt.Errorf("connect-ip HTTP/2 server sent GOAWAY: %v", f.ErrCode))
		}
	}

	if !stopWatch() {
		s.Close()
		return nil, nil, fmt.Errorf("connect-ip HTTP/2 handshake: %w", ctx.Err())
	}

	go s.readLoop()
	if keepAlivePeriod > 0 {
		go s.keepAliveLoop(keepAlivePeriod, pingTimeout)
	}
	return s, resp, nil
}

func (s *h2ConnectIPStream) writeConnectIPHeaders(targetURL *url.URL, authorization string) error {
	var hdrBuf bytes.Buffer
	enc := hpack.NewEncoder(&hdrBuf)
	writeField := func(name, value string) {
		_ = enc.WriteField(hpack.HeaderField{Name: name, Value: value})
	}
	writeField(":method", http.MethodConnect)
	writeField(":protocol", connectIPProtocol)
	writeField(":scheme", targetURL.Scheme)
	writeField(":authority", targetURL.Host)
	writeField(":path", targetURL.RequestURI())
	writeField(strings.ToLower(capsuleProtocolHeader), "?1")
	if authorization != "" {
		writeField("proxy-authorization", authorization)
	}

	block := hdrBuf.Bytes()
	maxFrame := int(s.peerMaxFrameSize)
	if maxFrame <= 0 {
		maxFrame = int(h2DefaultMaxFrameSize)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	first := true
	for len(block) > 0 {
		chunk := min(len(block), maxFrame)
		endHeaders := chunk == len(block)
		var err error
		if first {
			err = s.fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      h2ConnectIPStreamID,
				BlockFragment: block[:chunk],
				EndHeaders:    endHeaders,
				EndStream:     false,
			})
			first = false
		} else {
			err = s.fr.WriteContinuation(h2ConnectIPStreamID, endHeaders, block[:chunk])
		}
		if err != nil {
			return err
		}
		block = block[chunk:]
	}
	return s.bw.Flush()
}

func metaHeadersToResponse(f *http2.MetaHeadersFrame) (*http.Response, error) {
	statusStr := ""
	hdr := make(http.Header)
	for _, hf := range f.Fields {
		if hf.Name == ":status" {
			statusStr = hf.Value
			continue
		}
		if strings.HasPrefix(hf.Name, ":") {
			continue
		}
		hdr.Add(hf.Name, hf.Value)
	}
	code, err := strconv.Atoi(statusStr)
	if err != nil || code < 100 || code > 599 {
		return nil, fmt.Errorf("invalid HTTP/2 response :status %q", statusStr)
	}
	return &http.Response{
		StatusCode: code,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		ProtoMinor: 0,
		Header:     hdr,
	}, nil
}

func (s *h2ConnectIPStream) writeSettingsAck() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.tlsConn.SetWriteDeadline(time.Now().Add(h2WriteTimeout))
	defer func() { _ = s.tlsConn.SetWriteDeadline(time.Time{}) }()
	if err := s.fr.WriteSettingsAck(); err != nil {
		return err
	}
	return s.bw.Flush()
}

func (s *h2ConnectIPStream) writePingAck(data [8]byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.tlsConn.SetWriteDeadline(time.Now().Add(h2WriteTimeout))
	defer func() { _ = s.tlsConn.SetWriteDeadline(time.Time{}) }()
	if err := s.fr.WritePing(true, data); err != nil {
		return err
	}
	return s.bw.Flush()
}

func (s *h2ConnectIPStream) handleSettings(f *http2.SettingsFrame) error {
	if f.IsAck() {
		return nil
	}
	var settingsErr error
	s.sendMu.Lock()
	_ = f.ForeachSetting(func(setting http2.Setting) error {
		switch setting.ID {
		case http2.SettingMaxFrameSize:
			if setting.Val >= h2DefaultMaxFrameSize && setting.Val <= 16777215 {
				s.peerMaxFrameSize = setting.Val
			}
		case http2.SettingInitialWindowSize:
			if int64(setting.Val) > h2MaxWindow {
				settingsErr = errors.New("connect-ip HTTP/2 SETTINGS_INITIAL_WINDOW_SIZE overflow")
				return settingsErr
			}
			delta := int64(setting.Val) - s.peerInitialWin
			if s.streamSendWin+delta > h2MaxWindow {
				settingsErr = errors.New("connect-ip HTTP/2 stream send window overflow")
				return settingsErr
			}
			s.peerInitialWin = int64(setting.Val)
			s.streamSendWin += delta
		}
		return nil
	})
	if settingsErr == nil {
		s.sendCond.Broadcast()
	}
	s.sendMu.Unlock()
	if settingsErr != nil {
		return settingsErr
	}
	return s.writeSettingsAck()
}

func (s *h2ConnectIPStream) handleWindowUpdate(f *http2.WindowUpdateFrame) error {
	if f.Increment == 0 {
		return errors.New("connect-ip HTTP/2 invalid WINDOW_UPDATE increment 0")
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	switch f.StreamID {
	case 0:
		if s.connSendWin+int64(f.Increment) > h2MaxWindow {
			return errors.New("connect-ip HTTP/2 connection send window overflow")
		}
		s.connSendWin += int64(f.Increment)
	case h2ConnectIPStreamID:
		if s.streamSendWin+int64(f.Increment) > h2MaxWindow {
			return errors.New("connect-ip HTTP/2 stream send window overflow")
		}
		s.streamSendWin += int64(f.Increment)
	}
	s.sendCond.Broadcast()
	return nil
}

func (s *h2ConnectIPStream) consumeRecvWindow(connDelta, streamDelta uint32) {
	s.winMu.Lock()
	s.connRecvConsumed += connDelta
	s.streamRecvConsumed += streamDelta
	if s.connRecvConsumed >= h2WindowUpdateThreshold {
		s.pendingConnWin += s.connRecvConsumed
		s.connRecvConsumed = 0
	}
	if s.streamRecvConsumed >= h2WindowUpdateThreshold {
		s.pendingStreamWin += s.streamRecvConsumed
		s.streamRecvConsumed = 0
	}
	shouldStart := !s.winUpdating && (s.pendingConnWin > 0 || s.pendingStreamWin > 0)
	if shouldStart {
		s.winUpdating = true
	}
	s.winMu.Unlock()

	if !shouldStart {
		return
	}
	go s.flushWindowUpdates()
}

func (s *h2ConnectIPStream) flushWindowUpdates() {
	for {
		select {
		case <-s.done:
			s.winMu.Lock()
			s.pendingConnWin = 0
			s.pendingStreamWin = 0
			s.winUpdating = false
			s.winMu.Unlock()
			return
		default:
		}

		s.winMu.Lock()
		connInc := s.pendingConnWin
		streamInc := s.pendingStreamWin
		s.pendingConnWin = 0
		s.pendingStreamWin = 0
		if connInc == 0 && streamInc == 0 {
			s.winUpdating = false
			s.winMu.Unlock()
			return
		}
		s.winMu.Unlock()

		s.writeMu.Lock()
		_ = s.tlsConn.SetWriteDeadline(time.Now().Add(h2WriteTimeout))
		var err error
		if connInc > 0 {
			err = s.fr.WriteWindowUpdate(0, connInc)
		}
		if err == nil && streamInc > 0 {
			err = s.fr.WriteWindowUpdate(h2ConnectIPStreamID, streamInc)
		}
		if err == nil {
			err = s.bw.Flush()
		}
		_ = s.tlsConn.SetWriteDeadline(time.Time{})
		s.writeMu.Unlock()
		if err != nil {
			s.winMu.Lock()
			s.pendingConnWin = 0
			s.pendingStreamWin = 0
			s.winUpdating = false
			s.winMu.Unlock()
			s.closeWithError(err)
			return
		}
	}
}

func (s *h2ConnectIPStream) readLoop() {
	defer close(s.done)

	var exitErr error
	for {
		f, err := s.fr.ReadFrame()
		if err != nil {
			exitErr = err
			break
		}
		switch f := f.(type) {
		case *http2.DataFrame:
			frameLen := f.Header().Length
			data := f.Data()
			if f.StreamID != h2ConnectIPStreamID {
				if frameLen > 0 {
					s.consumeRecvWindow(frameLen, 0)
				}
				continue
			}
			padLen := frameLen - uint32(len(data))
			if padLen > 0 {
				s.consumeRecvWindow(padLen, padLen)
			}
			if len(data) > 0 {
				if err := s.recvPipe.push(data); err != nil {
					exitErr = err
					goto finish
				}
			}
			if f.StreamEnded() {
				exitErr = io.EOF
				goto finish
			}
		case *http2.SettingsFrame:
			if err := s.handleSettings(f); err != nil {
				exitErr = err
				goto finish
			}
		case *http2.WindowUpdateFrame:
			if err := s.handleWindowUpdate(f); err != nil {
				exitErr = err
				goto finish
			}
		case *http2.PingFrame:
			if f.IsAck() {
				select {
				case s.pingAckCh <- f.Data:
				default:
				}
			} else if err := s.writePingAck(f.Data); err != nil {
				exitErr = err
				goto finish
			}
		case *http2.RSTStreamFrame:
			if f.StreamID == h2ConnectIPStreamID {
				exitErr = fmt.Errorf("connect-ip HTTP/2 stream reset: %v", f.ErrCode)
				goto finish
			}
		case *http2.GoAwayFrame:
			exitErr = fmt.Errorf("connect-ip HTTP/2 server sent GOAWAY: %v", f.ErrCode)
			goto finish
		}
	}

finish:
	s.closeWithError(exitErr)
}

func (s *h2ConnectIPStream) keepAliveLoop(interval, timeout time.Duration) {
	if timeout <= 0 {
		timeout = defaultHandshakeTimeout
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
		}

		s.pingMu.Lock()
		s.pingSeq++
		seq := s.pingSeq
		s.pingMu.Unlock()

		var payload [8]byte
		binary.BigEndian.PutUint64(payload[:], seq)

		// Drain any stale ACK before sending.
		select {
		case <-s.pingAckCh:
		default:
		}

		s.writeMu.Lock()
		_ = s.tlsConn.SetWriteDeadline(time.Now().Add(min(timeout, h2WriteTimeout)))
		err := s.fr.WritePing(false, payload)
		if err == nil {
			err = s.bw.Flush()
		}
		_ = s.tlsConn.SetWriteDeadline(time.Time{})
		s.writeMu.Unlock()
		if err != nil {
			s.closeWithError(fmt.Errorf("connect-ip HTTP/2 keepalive ping: %w", err))
			return
		}

		timer := time.NewTimer(timeout)
		select {
		case <-s.done:
			timer.Stop()
			return
		case ack := <-s.pingAckCh:
			timer.Stop()
			if ack != payload {
				continue
			}
		case <-timer.C:
			s.closeWithError(errors.New("connect-ip HTTP/2 keepalive ping timed out"))
			return
		}
	}
}

func (s *h2ConnectIPStream) Read(p []byte) (int, error) {
	n, err := s.recvPipe.Read(p)
	if n > 0 {
		s.consumeRecvWindow(uint32(n), uint32(n))
	}
	return n, err
}

func (s *h2ConnectIPStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		s.sendMu.Lock()
		for !s.closed && (s.connSendWin <= 0 || s.streamSendWin <= 0) {
			s.sendCond.Wait()
		}
		if s.closed {
			err := s.closeErr
			s.sendMu.Unlock()
			if err == nil {
				err = net.ErrClosed
			}
			return total, err
		}
		chunk := int(min(int64(len(p)), int64(s.peerMaxFrameSize), s.connSendWin, s.streamSendWin))
		s.connSendWin -= int64(chunk)
		s.streamSendWin -= int64(chunk)
		s.sendMu.Unlock()

		s.writeMu.Lock()
		_ = s.tlsConn.SetWriteDeadline(time.Now().Add(h2WriteTimeout))
		err := s.fr.WriteData(h2ConnectIPStreamID, false, p[:chunk])
		if err == nil {
			err = s.bw.Flush()
		}
		_ = s.tlsConn.SetWriteDeadline(time.Time{})
		s.writeMu.Unlock()
		if err != nil {
			s.closeWithError(err)
			return total, err
		}
		total += chunk
		p = p[chunk:]
	}
	return total, nil
}

func (s *h2ConnectIPStream) closeWithError(err error) {
	s.closeOnce.Do(func() {
		s.sendMu.Lock()
		s.closed = true
		s.closeErr = err
		s.sendCond.Broadcast()
		s.sendMu.Unlock()

		s.recvPipe.closeWithError(err)
		_ = s.rawConn.Close()
		_ = s.tlsConn.Close()
	})
}

func (s *h2ConnectIPStream) Close() {
	s.closeWithError(net.ErrClosed)
}
