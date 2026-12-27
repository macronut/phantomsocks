package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/resolver"
)

const (
	http2DefaultHandshakeTimeout = 10 * time.Second
	http2DefaultKeepAlive        = 25 * time.Second
	http2WriteTimeout            = 30 * time.Second
	http2DefaultWindowSize       = int64(65535)
	http2MaxWindow               = int64(1<<31 - 1)
	http2DefaultMaxFrameSize     = uint32(16384)
	http2RecvWindowSize          = uint32(4 << 20)
	http2WindowUpdateThreshold   = uint32(1 << 20)
)

var (
	http2ClientsMu     sync.RWMutex
	http2Clients       = make(map[*config.Outbound]*http2ProxyClient)
	http2OpenOuterConn = resolver.OpenOuterTCPConn
)

func init() {
	config.RegisterOutboundCloser(closeAllHTTP2Clients)
}

func closeAllHTTP2Clients() {
	http2ClientsMu.Lock()
	clients := http2Clients
	http2Clients = make(map[*config.Outbound]*http2ProxyClient)
	http2ClientsMu.Unlock()

	for _, cl := range clients {
		_ = cl.Close()
	}
}

func getOrCreateHTTP2Client(outbound *config.Outbound) (*http2ProxyClient, error) {
	http2ClientsMu.RLock()
	cl, ok := http2Clients[outbound]
	http2ClientsMu.RUnlock()
	if ok {
		return cl, nil
	}

	http2ClientsMu.Lock()
	defer http2ClientsMu.Unlock()

	if cl, ok := http2Clients[outbound]; ok {
		return cl, nil
	}
	cl, err := newHTTP2ProxyClient(outbound)
	if err != nil {
		return nil, err
	}
	http2Clients[outbound] = cl
	return cl, nil
}

func dialHTTP2ProxyTCP(outbound *config.Outbound, host string, port int, header []byte) (net.Conn, packet.PacketSender, error) {
	cl, err := getOrCreateHTTP2Client(outbound)
	if err != nil {
		return nil, nil, err
	}

	ctx := context.Background()
	var cancel context.CancelFunc
	if outbound.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Millisecond*time.Duration(outbound.Timeout))
		defer cancel()
	}

	conn, err := cl.DialTCP(ctx, host, port)
	if err != nil {
		return nil, nil, err
	}
	if len(header) > 0 {
		if _, err := conn.Write(header); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
	}
	return conn, nil, nil
}

func dialHTTP2ProxyUDP(outbound *config.Outbound, host string, port int, deadline time.Time) (net.Conn, error) {
	cl, err := getOrCreateHTTP2Client(outbound)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	var cancel context.CancelFunc
	if !deadline.IsZero() {
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	} else if outbound.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Millisecond*time.Duration(outbound.Timeout))
		defer cancel()
	}

	return cl.DialUDP(ctx, host, port)
}

type http2ProxyClient struct {
	host          string
	port          int
	authority     string
	udpTemplate   string
	authorization string
	insecure      bool
	minTLS        uint16
	timeout       time.Duration
	outerTCP      masque.OuterTCPConfig

	ctx      context.Context
	cancel   context.CancelFunc
	stopOnce sync.Once

	dialMu  sync.Mutex
	mu      sync.RWMutex
	current *http2ProxyConn
}

func newHTTP2ProxyClient(outbound *config.Outbound) (*http2ProxyClient, error) {
	host, port, authority, udpTmpl, err := parseHTTPProxyAddress(outbound.Address)
	if err != nil {
		return nil, err
	}
	var timeout time.Duration
	if outbound.Timeout > 0 {
		timeout = time.Millisecond * time.Duration(outbound.Timeout)
	}
	minTLS := uint16(tls.VersionTLS12)
	if outbound.Hints.TLS&config.TLSHintTLS13 != 0 {
		minTLS = tls.VersionTLS13
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &http2ProxyClient{
		host:          host,
		port:          port,
		authority:     authority,
		udpTemplate:   udpTmpl,
		authorization: outbound.Authorization,
		insecure:      outbound.Hints.TLS&config.TLSHintInsecure != 0,
		minTLS:        minTLS,
		timeout:       timeout,
		outerTCP: masque.OuterTCPConfig{
			Device:  outbound.Device,
			MTU:     outbound.MTU,
			TTL:     outbound.TTL,
			MaxTTL:  outbound.MaxTTL,
			Timeout: outbound.Timeout,
			TCPHint: outbound.Hints.TCP,
			TLSHint: outbound.Hints.TLS,
		},
		ctx:    ctx,
		cancel: cancel,
	}, nil
}

func (c *http2ProxyClient) handshakeTimeout() time.Duration {
	if c.timeout > 0 && c.timeout < http2DefaultHandshakeTimeout {
		return c.timeout
	}
	return http2DefaultHandshakeTimeout
}

func (c *http2ProxyClient) activeConn() *http2ProxyConn {
	c.mu.RLock()
	conn := c.current
	c.mu.RUnlock()
	if conn != nil && conn.usable() {
		return conn
	}
	return nil
}

func (c *http2ProxyClient) ensureConn(ctx context.Context) (*http2ProxyConn, error) {
	if err := c.ctx.Err(); err != nil {
		return nil, net.ErrClosed
	}
	if conn := c.activeConn(); conn != nil {
		return conn, nil
	}

	c.dialMu.Lock()
	defer c.dialMu.Unlock()

	if err := c.ctx.Err(); err != nil {
		return nil, net.ErrClosed
	}
	if conn := c.activeConn(); conn != nil {
		return conn, nil
	}

	c.mu.Lock()
	prev := c.current
	c.current = nil
	c.mu.Unlock()
	if prev != nil {
		prev.closeWithError(net.ErrClosed)
	}

	dialCtx, cancel := context.WithTimeout(ctx, c.handshakeTimeout())
	defer cancel()
	stopWatch := context.AfterFunc(c.ctx, cancel)
	defer stopWatch()

	conn, err := c.dialConn(dialCtx)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		conn.closeWithError(net.ErrClosed)
		return nil, net.ErrClosed
	}
	c.current = conn
	c.mu.Unlock()
	return conn, nil
}

func (c *http2ProxyClient) dialConn(ctx context.Context) (*http2ProxyConn, error) {
	tlsCfg := &tls.Config{
		NextProtos:         []string{http2.NextProtoTLS},
		MinVersion:         c.minTLS,
		InsecureSkipVerify: c.insecure,
	}
	if net.ParseIP(c.host) == nil {
		tlsCfg.ServerName = c.host
	}

	rawConn, err := http2OpenOuterConn(ctx, c.host, c.port, c.outerTCP)
	if err != nil {
		return nil, fmt.Errorf("open http2 proxy TCP connection for %s:%d: %w", c.host, c.port, err)
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("http2 proxy TLS handshake %s:%d: %w", c.host, c.port, err)
	}
	if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != http2.NextProtoTLS {
		_ = rawConn.Close()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("http2 proxy negotiated ALPN %q, want %q", proto, http2.NextProtoTLS)
	}

	return newHTTP2ProxyConn(ctx, rawConn, tlsConn, http2DefaultKeepAlive, c.handshakeTimeout())
}

// DialTCP establishes a TCP tunnel via RFC 9113 Section 8.5 HTTP/2 CONNECT.
func (c *http2ProxyClient) DialTCP(ctx context.Context, host string, port int) (net.Conn, error) {
	conn, err := c.ensureConn(ctx)
	if err != nil {
		return nil, err
	}

	target := net.JoinHostPort(netutil.CleanHost(host), strconv.Itoa(port))
	fields := []hpack.HeaderField{
		{Name: ":method", Value: http.MethodConnect},
		{Name: ":authority", Value: target},
	}
	if c.authorization != "" {
		fields = append(fields, hpack.HeaderField{Name: "proxy-authorization", Value: c.authorization})
	}

	st, resp, err := conn.openStream(ctx, fields, httpProxyAddr{network: "tcp", addr: target})
	if err != nil {
		return nil, fmt.Errorf("http2 CONNECT %s: %w", target, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = st.Close()
		return nil, fmt.Errorf("http2 CONNECT %s rejected with HTTP %d", target, resp.StatusCode)
	}
	return st, nil
}

// DialUDP establishes a UDP tunnel via RFC 9298 CONNECT-UDP over HTTP/2 (RFC 8441 + RFC 9297 DATAGRAM capsules).
func (c *http2ProxyClient) DialUDP(ctx context.Context, host string, port int) (net.Conn, error) {
	conn, err := c.ensureConn(ctx)
	if err != nil {
		return nil, err
	}
	if !conn.extendedConnectEnabled {
		return nil, errors.New("http2 proxy does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441)")
	}

	targetURL, err := expandConnectUDPURI(c.authority, c.udpTemplate, host, port)
	if err != nil {
		return nil, err
	}
	fields := []hpack.HeaderField{
		{Name: ":method", Value: http.MethodConnect},
		{Name: ":protocol", Value: connectUDPProtocol},
		{Name: ":scheme", Value: targetURL.Scheme},
		{Name: ":authority", Value: targetURL.Host},
		{Name: ":path", Value: targetURL.RequestURI()},
		{Name: strings.ToLower(capsuleProtocolHeaderName), Value: "?1"},
	}
	if c.authorization != "" {
		fields = append(fields, hpack.HeaderField{Name: "proxy-authorization", Value: c.authorization})
	}

	target := net.JoinHostPort(netutil.CleanHost(host), strconv.Itoa(port))
	st, resp, err := conn.openStream(ctx, fields, httpProxyAddr{network: "udp", addr: target})
	if err != nil {
		return nil, fmt.Errorf("http2 CONNECT-UDP %s: %w", target, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = st.Close()
		return nil, fmt.Errorf("http2 CONNECT-UDP %s rejected with HTTP %d", target, resp.StatusCode)
	}
	capsuleOK, err := parseCapsuleProtocolHeader(resp.Header.Values(capsuleProtocolHeaderName))
	if err != nil || !capsuleOK {
		_ = st.Close()
		if err != nil {
			return nil, fmt.Errorf("http2 CONNECT-UDP %s response: %w", target, err)
		}
		return nil, fmt.Errorf("http2 CONNECT-UDP %s response rejected Capsule-Protocol (?0)", target)
	}

	return &capsuleConnectUDPConn{
		conn:   st,
		parser: newProxyCapsuleParser(st),
		remote: httpProxyAddr{network: "udp", addr: target},
	}, nil
}

func (c *http2ProxyClient) Close() error {
	c.stopOnce.Do(func() {
		c.cancel()
		c.dialMu.Lock()
		c.mu.Lock()
		prev := c.current
		c.current = nil
		c.mu.Unlock()
		c.dialMu.Unlock()
		if prev != nil {
			prev.closeWithError(net.ErrClosed)
		}
	})
	return nil
}

type http2StreamResponse struct {
	resp *http.Response
	err  error
}

type http2WriteOp struct {
	fn   func() error
	done chan error
}

type http2ProxyConn struct {
	rawConn net.Conn
	tlsConn net.Conn
	bw      *bufio.Writer
	fr      *http2.Framer

	extendedConnectEnabled bool

	ctrlMu      sync.Mutex
	ctrlQueue   []http2WriteOp
	ctrlNotify  chan struct{}
	dataCh      chan http2WriteOp
	writeDoneCh chan struct{}

	openMu sync.Mutex

	mu               sync.Mutex
	connSendWin      int64
	peerInitialWin   int64
	peerMaxFrameSize uint32
	nextStreamID     uint32
	streams          map[uint32]*http2ProxyStream
	goAway           bool
	closed           bool
	closeErr         error

	winMu            sync.Mutex
	connRecvConsumed uint32

	pingMu    sync.Mutex
	pingAckCh chan [8]byte
	pingSeq   uint64

	closeOnce sync.Once
	done      chan struct{}
}

func newHTTP2ProxyConn(
	ctx context.Context,
	rawConn net.Conn,
	tlsConn net.Conn,
	keepAlivePeriod time.Duration,
	pingTimeout time.Duration,
) (*http2ProxyConn, error) {
	bw := bufio.NewWriterSize(tlsConn, 32*1024)
	br := bufio.NewReaderSize(tlsConn, 32*1024)
	fr := http2.NewFramer(bw, br)
	fr.SetMaxReadFrameSize(1 << 20)
	fr.SetReuseFrames()
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)

	c := &http2ProxyConn{
		rawConn:          rawConn,
		tlsConn:          tlsConn,
		bw:               bw,
		fr:               fr,
		ctrlNotify:       make(chan struct{}, 1),
		dataCh:           make(chan http2WriteOp, 128),
		writeDoneCh:      make(chan struct{}),
		connSendWin:      http2DefaultWindowSize,
		peerInitialWin:   http2DefaultWindowSize,
		peerMaxFrameSize: http2DefaultMaxFrameSize,
		nextStreamID:     1,
		streams:          make(map[uint32]*http2ProxyStream),
		pingAckCh:        make(chan [8]byte, 1),
		done:             make(chan struct{}),
	}

	stopWatch := context.AfterFunc(ctx, func() {
		c.closeWithError(ctx.Err())
	})
	fail := func(err error) (*http2ProxyConn, error) {
		if !stopWatch() && ctx.Err() != nil {
			err = ctx.Err()
		}
		c.closeWithError(err)
		return nil, err
	}

	if _, err := bw.WriteString(http2.ClientPreface); err != nil {
		return fail(fmt.Errorf("write HTTP/2 preface: %w", err))
	}
	if err := fr.WriteSettings(
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: http2RecvWindowSize},
		http2.Setting{ID: http2.SettingMaxFrameSize, Val: http2DefaultMaxFrameSize},
		http2.Setting{ID: http2.SettingEnablePush, Val: 0},
	); err != nil {
		return fail(fmt.Errorf("write HTTP/2 SETTINGS: %w", err))
	}
	if diff := http2RecvWindowSize - uint32(http2DefaultWindowSize); diff > 0 {
		if err := fr.WriteWindowUpdate(0, diff); err != nil {
			return fail(fmt.Errorf("write HTTP/2 initial WINDOW_UPDATE: %w", err))
		}
	}
	if err := bw.Flush(); err != nil {
		return fail(fmt.Errorf("flush HTTP/2 preface: %w", err))
	}

	// Read server's initial SETTINGS before accepting streams.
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
			var settingsErr error
			_ = f.ForeachSetting(func(setting http2.Setting) error {
				switch setting.ID {
				case http2.SettingEnableConnectProtocol:
					c.extendedConnectEnabled = setting.Val == 1
				case http2.SettingMaxFrameSize:
					if setting.Val >= http2DefaultMaxFrameSize && setting.Val <= 16777215 {
						c.peerMaxFrameSize = setting.Val
					}
				case http2.SettingInitialWindowSize:
					if int64(setting.Val) > http2MaxWindow {
						settingsErr = errors.New("http2 SETTINGS_INITIAL_WINDOW_SIZE overflow")
						return settingsErr
					}
					c.peerInitialWin = int64(setting.Val)
				}
				return nil
			})
			if settingsErr != nil {
				return fail(settingsErr)
			}
			if err := fr.WriteSettingsAck(); err != nil {
				return fail(fmt.Errorf("write HTTP/2 SETTINGS ACK: %w", err))
			}
			if err := bw.Flush(); err != nil {
				return fail(fmt.Errorf("flush HTTP/2 SETTINGS ACK: %w", err))
			}
			goto ready
		case *http2.WindowUpdateFrame:
			if err := c.handleWindowUpdate(f); err != nil {
				return fail(err)
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				if err := fr.WritePing(true, f.Data); err != nil {
					return fail(err)
				}
				if err := bw.Flush(); err != nil {
					return fail(err)
				}
			}
		case *http2.GoAwayFrame:
			return fail(fmt.Errorf("HTTP/2 proxy sent GOAWAY (%v) before SETTINGS", f.ErrCode))
		}
	}

ready:
	if !stopWatch() {
		c.closeWithError(ctx.Err())
		return nil, fmt.Errorf("http2 proxy handshake: %w", ctx.Err())
	}

	go c.writeLoop()
	go c.readLoop()
	if keepAlivePeriod > 0 {
		go c.keepAliveLoop(keepAlivePeriod, pingTimeout)
	}
	return c, nil
}

var errHTTP2StreamClosed = errors.New("http2 stream closed")

func (c *http2ProxyConn) writeLoop() {
	defer close(c.writeDoneCh)
	var pending []chan error
	const maxBatch = 64

	notify := func(ch chan error, err error) {
		select {
		case ch <- err:
		default:
		}
	}

	runOp := func(op http2WriteOp) error {
		err := op.fn()
		if errors.Is(err, errHTTP2StreamClosed) {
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
			_ = c.tlsConn.SetWriteDeadline(time.Time{})
			return nil
		}
		_ = c.tlsConn.SetWriteDeadline(time.Now().Add(http2WriteTimeout))
		err := c.bw.Flush()
		_ = c.tlsConn.SetWriteDeadline(time.Time{})
		for _, ch := range pending {
			notify(ch, err)
		}
		clear(pending)
		pending = pending[:0]
		if err != nil {
			c.closeWithError(err)
		}
		return err
	}

	for {
		select {
		case <-c.done:
			return
		default:
		}

		op, ok := c.popCtrl()
		if !ok {
			select {
			case <-c.done:
				return
			case <-c.ctrlNotify:
				if op, ok = c.popCtrl(); !ok {
					continue
				}
			case op = <-c.dataCh:
			}
		}

		_ = c.tlsConn.SetWriteDeadline(time.Now().Add(http2WriteTimeout))
		if err := runOp(op); err != nil {
			_ = c.tlsConn.SetWriteDeadline(time.Time{})
			for _, ch := range pending {
				notify(ch, err)
			}
			c.closeWithError(err)
			return
		}

		for range maxBatch - 1 {
			select {
			case <-c.done:
				_ = c.tlsConn.SetWriteDeadline(time.Time{})
				err := c.closedError()
				for _, ch := range pending {
					notify(ch, err)
				}
				return
			default:
			}
			next, ok := c.popCtrl()
			if !ok {
				select {
				case <-c.done:
					_ = c.tlsConn.SetWriteDeadline(time.Time{})
					err := c.closedError()
					for _, ch := range pending {
						notify(ch, err)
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
				_ = c.tlsConn.SetWriteDeadline(time.Time{})
				for _, ch := range pending {
					notify(ch, err)
				}
				c.closeWithError(err)
				return
			}
		}

	doFlush:
		if err := flushBatch(); err != nil {
			return
		}
	}
}

const maxHTTP2CtrlQueue = 4096

func (c *http2ProxyConn) pushCtrl(op http2WriteOp) bool {
	c.ctrlMu.Lock()
	if len(c.ctrlQueue) >= maxHTTP2CtrlQueue {
		c.ctrlMu.Unlock()
		c.closeWithError(errors.New("http2 control queue overflow"))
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

func (c *http2ProxyConn) popCtrl() (http2WriteOp, bool) {
	c.ctrlMu.Lock()
	if len(c.ctrlQueue) == 0 {
		c.ctrlMu.Unlock()
		return http2WriteOp{}, false
	}
	op := c.ctrlQueue[0]
	var zero http2WriteOp
	c.ctrlQueue[0] = zero
	c.ctrlQueue = c.ctrlQueue[1:]
	if len(c.ctrlQueue) == 0 {
		c.ctrlQueue = nil
	}
	c.ctrlMu.Unlock()
	return op, true
}

func (c *http2ProxyConn) enqueueWriteSync(fn func() error, ctrl bool) error {
	select {
	case <-c.done:
		return c.closedError()
	case <-c.writeDoneCh:
		return c.closedError()
	default:
	}
	done := make(chan error, 1)
	op := http2WriteOp{fn: fn, done: done}
	if ctrl {
		if !c.pushCtrl(op) {
			return c.closedError()
		}
	} else {
		select {
		case c.dataCh <- op:
		case <-c.done:
			return c.closedError()
		case <-c.writeDoneCh:
			return c.closedError()
		}
	}
	select {
	case err := <-done:
		return err
	case <-c.writeDoneCh:
		return c.closedError()
	}
}

func (c *http2ProxyConn) enqueueCtrlAsync(fn func() error) {
	select {
	case <-c.done:
		return
	default:
	}
	c.pushCtrl(http2WriteOp{fn: fn})
}

func (c *http2ProxyConn) closedError() error {
	c.mu.Lock()
	err := c.closeErr
	c.mu.Unlock()
	if err == nil {
		return net.ErrClosed
	}
	return err
}

func (c *http2ProxyConn) wakeAllStreamsLocked() {
	for _, st := range c.streams {
		st.signalSend()
	}
}

func (c *http2ProxyConn) usable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed && !c.goAway
}

func (c *http2ProxyConn) openStream(ctx context.Context, fields []hpack.HeaderField, remote net.Addr) (*http2ProxyStream, *http.Response, error) {
	c.openMu.Lock()
	c.mu.Lock()
	if c.closed || c.goAway {
		err := c.closeErr
		c.mu.Unlock()
		c.openMu.Unlock()
		if err == nil {
			err = net.ErrClosed
		}
		return nil, nil, err
	}
	if c.nextStreamID == 0 || c.nextStreamID > 0x7fffffff {
		c.goAway = true
		c.mu.Unlock()
		c.openMu.Unlock()
		return nil, nil, errors.New("http2 stream IDs exhausted")
	}
	id := c.nextStreamID
	c.nextStreamID += 2
	st := newHTTP2ProxyStream(c, id, c.peerInitialWin, remote)
	c.streams[id] = st
	maxFrame := int(c.peerMaxFrameSize)
	c.mu.Unlock()

	err := c.writeHeaders(id, fields, maxFrame)
	c.openMu.Unlock()
	if err != nil {
		st.abort(err)
		return nil, nil, err
	}

	select {
	case res := <-st.respCh:
		if res.err != nil {
			_ = st.Close()
			return nil, nil, res.err
		}
		return st, res.resp, nil
	case <-ctx.Done():
		_ = st.Close()
		return nil, nil, ctx.Err()
	case <-c.done:
		_ = st.Close()
		c.mu.Lock()
		err := c.closeErr
		c.mu.Unlock()
		if err == nil {
			err = net.ErrClosed
		}
		return nil, nil, err
	}
}

func (c *http2ProxyConn) writeHeaders(streamID uint32, fields []hpack.HeaderField, maxFrame int) error {
	var hdrBuf bytes.Buffer
	enc := hpack.NewEncoder(&hdrBuf)
	for _, hf := range fields {
		_ = enc.WriteField(hf)
	}
	block := hdrBuf.Bytes()
	if maxFrame <= 0 {
		maxFrame = int(http2DefaultMaxFrameSize)
	}

	return c.enqueueWriteSync(func() error {
		rem := block
		first := true
		for len(rem) > 0 {
			chunk := min(len(rem), maxFrame)
			endHeaders := chunk == len(rem)
			var err error
			if first {
				err = c.fr.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      streamID,
					BlockFragment: rem[:chunk],
					EndHeaders:    endHeaders,
					EndStream:     false,
				})
				first = false
			} else {
				err = c.fr.WriteContinuation(streamID, endHeaders, rem[:chunk])
			}
			if err != nil {
				return err
			}
			rem = rem[chunk:]
		}
		return nil
	}, true)
}

func (c *http2ProxyConn) writeSettingsAck() error {
	c.enqueueCtrlAsync(c.fr.WriteSettingsAck)
	return nil
}

func (c *http2ProxyConn) writePingAck(data [8]byte) error {
	c.enqueueCtrlAsync(func() error { return c.fr.WritePing(true, data) })
	return nil
}

func (c *http2ProxyConn) writeRSTStream(streamID uint32, code http2.ErrCode) {
	c.enqueueCtrlAsync(func() error { return c.fr.WriteRSTStream(streamID, code) })
}

func (c *http2ProxyConn) consumeConnWindow(delta uint32) {
	if delta == 0 {
		return
	}
	c.winMu.Lock()
	c.connRecvConsumed += delta
	var send uint32
	if c.connRecvConsumed >= http2WindowUpdateThreshold {
		send = c.connRecvConsumed
		c.connRecvConsumed = 0
	}
	c.winMu.Unlock()
	if send == 0 {
		return
	}
	inc := send
	c.enqueueCtrlAsync(func() error { return c.fr.WriteWindowUpdate(0, inc) })
}

func (c *http2ProxyConn) handleSettings(f *http2.SettingsFrame) error {
	if f.IsAck() {
		return nil
	}
	var settingsErr error
	c.mu.Lock()
	_ = f.ForeachSetting(func(setting http2.Setting) error {
		switch setting.ID {
		case http2.SettingMaxFrameSize:
			if setting.Val >= http2DefaultMaxFrameSize && setting.Val <= 16777215 {
				c.peerMaxFrameSize = setting.Val
			}
		case http2.SettingInitialWindowSize:
			if int64(setting.Val) > http2MaxWindow {
				settingsErr = errors.New("http2 SETTINGS_INITIAL_WINDOW_SIZE overflow")
				return settingsErr
			}
			delta := int64(setting.Val) - c.peerInitialWin
			for _, st := range c.streams {
				if st.sendWin+delta > http2MaxWindow {
					settingsErr = errors.New("http2 stream send window overflow")
					return settingsErr
				}
			}
			c.peerInitialWin = int64(setting.Val)
			for _, st := range c.streams {
				st.sendWin += delta
			}
		}
		return nil
	})
	if settingsErr == nil {
		c.wakeAllStreamsLocked()
	}
	c.mu.Unlock()
	if settingsErr != nil {
		return settingsErr
	}
	return c.writeSettingsAck()
}

func (c *http2ProxyConn) handleWindowUpdate(f *http2.WindowUpdateFrame) error {
	if f.Increment == 0 {
		if f.StreamID == 0 {
			return errors.New("http2 connection WINDOW_UPDATE increment 0")
		}
		c.mu.Lock()
		st := c.streams[f.StreamID]
		c.mu.Unlock()
		if st != nil {
			err := fmt.Errorf("http2 stream %d invalid WINDOW_UPDATE increment 0", f.StreamID)
			st.deliverResp(nil, err)
			st.closeLocal(err)
			c.writeRSTStream(f.StreamID, http2.ErrCodeProtocol)
		}
		return nil
	}
	c.mu.Lock()
	if f.StreamID == 0 {
		if c.connSendWin+int64(f.Increment) > http2MaxWindow {
			c.mu.Unlock()
			return errors.New("http2 connection send window overflow")
		}
		c.connSendWin += int64(f.Increment)
		c.wakeAllStreamsLocked()
		c.mu.Unlock()
		return nil
	}
	if st, ok := c.streams[f.StreamID]; ok {
		if st.sendWin+int64(f.Increment) > http2MaxWindow {
			c.mu.Unlock()
			err := fmt.Errorf("http2 stream %d send window overflow", f.StreamID)
			st.deliverResp(nil, err)
			st.closeLocal(err)
			c.writeRSTStream(f.StreamID, http2.ErrCodeFlowControl)
			return nil
		}
		st.sendWin += int64(f.Increment)
		st.signalSend()
	}
	c.mu.Unlock()
	return nil
}

func parseHTTP2MetaResponse(f *http2.MetaHeadersFrame) (*http.Response, error) {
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

func (c *http2ProxyConn) readLoop() {
	defer close(c.done)

	var exitErr error
	for {
		f, err := c.fr.ReadFrame()
		if err != nil {
			exitErr = err
			break
		}
		switch f := f.(type) {
		case *http2.MetaHeadersFrame:
			c.mu.Lock()
			st := c.streams[f.StreamID]
			c.mu.Unlock()
			if st == nil {
				continue
			}
			resp, err := parseHTTP2MetaResponse(f)
			if err != nil {
				st.deliverResp(nil, err)
				st.abort(err)
				continue
			}
			if resp.StatusCode >= 100 && resp.StatusCode < 200 {
				continue
			}
			st.deliverResp(resp, nil)
			if f.StreamEnded() {
				st.markPeerEOF()
			}
		case *http2.DataFrame:
			frameLen := f.Header().Length
			data := f.Data()
			if frameLen > 0 {
				c.consumeConnWindow(frameLen)
			}
			c.mu.Lock()
			st := c.streams[f.StreamID]
			c.mu.Unlock()
			if st == nil {
				continue
			}
			padLen := frameLen - uint32(len(data))
			if padLen > 0 {
				st.consumeStreamWindow(padLen)
			}
			if len(data) > 0 {
				_ = st.pushData(data)
			}
			if f.StreamEnded() {
				st.markPeerEOF()
			}
		case *http2.SettingsFrame:
			if err := c.handleSettings(f); err != nil {
				exitErr = err
				goto finish
			}
		case *http2.WindowUpdateFrame:
			if err := c.handleWindowUpdate(f); err != nil {
				exitErr = err
				goto finish
			}
		case *http2.PingFrame:
			if f.IsAck() {
				select {
				case c.pingAckCh <- f.Data:
				default:
				}
			} else if err := c.writePingAck(f.Data); err != nil {
				exitErr = err
				goto finish
			}
		case *http2.RSTStreamFrame:
			c.mu.Lock()
			st := c.streams[f.StreamID]
			delete(c.streams, f.StreamID)
			c.mu.Unlock()
			if st != nil {
				err := fmt.Errorf("http2 stream %d reset: %v", f.StreamID, f.ErrCode)
				st.deliverResp(nil, err)
				st.closeLocal(err)
			}
		case *http2.GoAwayFrame:
			c.mu.Lock()
			c.goAway = true
			var doomed []*http2ProxyStream
			for id, st := range c.streams {
				if id > f.LastStreamID || f.ErrCode != http2.ErrCodeNo {
					doomed = append(doomed, st)
					delete(c.streams, id)
				}
			}
			c.mu.Unlock()
			goAwayErr := fmt.Errorf("http2 proxy sent GOAWAY: %v", f.ErrCode)
			for _, st := range doomed {
				st.deliverResp(nil, goAwayErr)
				st.closeLocal(goAwayErr)
			}
			if f.ErrCode != http2.ErrCodeNo {
				exitErr = goAwayErr
				goto finish
			}
		}
	}

finish:
	c.closeWithError(exitErr)
}

func (c *http2ProxyConn) keepAliveLoop(interval, timeout time.Duration) {
	if timeout <= 0 {
		timeout = http2DefaultHandshakeTimeout
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
		}

		c.pingMu.Lock()
		c.pingSeq++
		seq := c.pingSeq
		c.pingMu.Unlock()

		var payload [8]byte
		binary.BigEndian.PutUint64(payload[:], seq)
		select {
		case <-c.pingAckCh:
		default:
		}

		timer := time.NewTimer(timeout)
		pingDone := make(chan error, 1)
		if !c.pushCtrl(http2WriteOp{
			fn:   func() error { return c.fr.WritePing(false, payload) },
			done: pingDone,
		}) {
			timer.Stop()
			return
		}
		select {
		case <-c.done:
			timer.Stop()
			return
		case err := <-pingDone:
			if err != nil {
				timer.Stop()
				c.closeWithError(fmt.Errorf("http2 proxy keepalive ping: %w", err))
				return
			}
		case <-timer.C:
			c.closeWithError(errors.New("http2 proxy keepalive ping timed out"))
			return
		}

		select {
		case <-c.done:
			timer.Stop()
			return
		case <-c.pingAckCh:
			timer.Stop()
		case <-timer.C:
			c.closeWithError(errors.New("http2 proxy keepalive ping timed out"))
			return
		}
	}
}

func (c *http2ProxyConn) closeWithError(err error) {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.closeErr = err
		streams := c.streams
		c.streams = make(map[uint32]*http2ProxyStream)
		c.mu.Unlock()

		for _, st := range streams {
			st.deliverResp(nil, err)
			st.closeLocal(err)
		}
		_ = c.rawConn.Close()
		_ = c.tlsConn.Close()
	})
}

type http2ProxyStream struct {
	conn   *http2ProxyConn
	id     uint32
	remote net.Addr

	respOnce sync.Once
	respCh   chan http2StreamResponse

	// Protected by conn.mu; notified individually via sendReady.
	sendWin         int64
	sendReady       chan struct{}
	writeMu         sync.Mutex
	writeClosed     bool
	writeClosedFlag atomic.Bool
	writeErr        error
	writeDeadline time.Time
	writeTimer    *time.Timer

	// Receive chunk queue and read deadline.
	recvMu       sync.Mutex
	recvCond     *sync.Cond
	recvChunks   [][]byte
	recvHead     int
	recvClosed   bool
	recvErr      error
	readDeadline time.Time
	readTimer    *time.Timer

	winMu        sync.Mutex
	recvConsumed uint32

	closeOnce sync.Once
}

func newHTTP2ProxyStream(conn *http2ProxyConn, id uint32, initialWin int64, remote net.Addr) *http2ProxyStream {
	st := &http2ProxyStream{
		conn:      conn,
		id:        id,
		remote:    remote,
		respCh:    make(chan http2StreamResponse, 1),
		sendWin:   initialWin,
		sendReady: make(chan struct{}, 1),
	}
	st.recvCond = sync.NewCond(&st.recvMu)
	return st
}

func (s *http2ProxyStream) signalSend() {
	select {
	case s.sendReady <- struct{}{}:
	default:
	}
}

func (s *http2ProxyStream) deliverResp(resp *http.Response, err error) {
	s.respOnce.Do(func() {
		s.respCh <- http2StreamResponse{resp: resp, err: err}
	})
}

func (s *http2ProxyStream) pushData(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	cp := bytes.Clone(data)
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	if s.recvClosed {
		return net.ErrClosed
	}
	s.recvChunks = append(s.recvChunks, cp)
	s.recvCond.Signal()
	return nil
}

func (s *http2ProxyStream) markPeerEOF() {
	s.recvMu.Lock()
	if !s.recvClosed {
		s.recvClosed = true
		s.recvErr = io.EOF
		s.recvCond.Broadcast()
	}
	s.recvMu.Unlock()
}

func (s *http2ProxyStream) consumeStreamWindow(delta uint32) {
	if delta == 0 {
		return
	}
	s.winMu.Lock()
	s.recvConsumed += delta
	var send uint32
	if s.recvConsumed >= http2WindowUpdateThreshold {
		send = s.recvConsumed
		s.recvConsumed = 0
	}
	s.winMu.Unlock()
	if send == 0 {
		return
	}
	inc := send
	id := s.id
	s.conn.enqueueCtrlAsync(func() error { return s.conn.fr.WriteWindowUpdate(id, inc) })
}

func (s *http2ProxyStream) Read(p []byte) (int, error) {
	s.recvMu.Lock()
	for len(s.recvChunks) == 0 {
		if s.recvClosed {
			err := s.recvErr
			s.recvMu.Unlock()
			if err == nil {
				return 0, io.EOF
			}
			return 0, err
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			s.recvMu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		s.recvCond.Wait()
	}
	n := 0
	for len(s.recvChunks) > 0 && n < len(p) {
		cur := s.recvChunks[0][s.recvHead:]
		copied := copy(p[n:], cur)
		n += copied
		s.recvHead += copied
		if s.recvHead >= len(s.recvChunks[0]) {
			s.recvChunks[0] = nil
			s.recvChunks = s.recvChunks[1:]
			s.recvHead = 0
		}
	}
	if len(s.recvChunks) == 0 {
		s.recvChunks = nil
	}
	recvClosed := s.recvClosed
	s.recvMu.Unlock()

	if n > 0 && !recvClosed {
		s.consumeStreamWindow(uint32(n))
	}
	return n, nil
}

func (s *http2ProxyStream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	total := 0
	for len(p) > 0 {
		var chunk int
		for {
			s.conn.mu.Lock()
			if s.conn.closed || s.writeClosed {
				err := s.writeErr
				if err == nil {
					err = s.conn.closeErr
				}
				s.conn.mu.Unlock()
				if err == nil {
					err = net.ErrClosed
				}
				return total, err
			}
			if s.conn.connSendWin > 0 && s.sendWin > 0 {
				chunk = int(min(int64(len(p)), int64(s.conn.peerMaxFrameSize), s.conn.connSendWin, s.sendWin))
				s.conn.connSendWin -= int64(chunk)
				s.sendWin -= int64(chunk)
				s.conn.mu.Unlock()
				break
			}
			if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
				s.conn.mu.Unlock()
				return total, os.ErrDeadlineExceeded
			}
			s.conn.mu.Unlock()

			select {
			case <-s.sendReady:
			case <-s.conn.done:
			}
		}

		payload := p[:chunk]
		err := s.conn.enqueueWriteSync(func() error {
			if s.writeClosedFlag.Load() {
				s.conn.mu.Lock()
				s.conn.connSendWin += int64(chunk)
				s.conn.wakeAllStreamsLocked()
				s.conn.mu.Unlock()
				return errHTTP2StreamClosed
			}
			return s.conn.fr.WriteData(s.id, false, payload)
		}, false)
		if err != nil {
			if !s.writeClosedFlag.Load() {
				s.conn.closeWithError(err)
			}
			return total, err
		}
		total += chunk
		p = p[chunk:]
	}
	return total, nil
}

func (s *http2ProxyStream) closeLocal(err error) {
	s.closeOnce.Do(func() {
		s.recvMu.Lock()
		if s.readTimer != nil {
			s.readTimer.Stop()
			s.readTimer = nil
		}
		if !s.recvClosed {
			s.recvClosed = true
			s.recvErr = err
		}
		if errors.Is(err, net.ErrClosed) {
			s.recvChunks = nil
			s.recvHead = 0
		}
		s.recvCond.Broadcast()
		s.recvMu.Unlock()

		s.conn.mu.Lock()
		if s.writeTimer != nil {
			s.writeTimer.Stop()
			s.writeTimer = nil
		}
		s.writeClosed = true
		s.writeClosedFlag.Store(true)
		s.writeErr = err
		delete(s.conn.streams, s.id)
		s.signalSend()
		s.conn.mu.Unlock()
	})
}

func (s *http2ProxyStream) abort(err error) {
	s.closeLocal(err)
	s.conn.writeRSTStream(s.id, http2.ErrCodeCancel)
}

func (s *http2ProxyStream) Close() error {
	s.closeLocal(net.ErrClosed)
	s.conn.writeRSTStream(s.id, http2.ErrCodeCancel)
	return nil
}

func (s *http2ProxyStream) LocalAddr() net.Addr  { return s.conn.tlsConn.LocalAddr() }
func (s *http2ProxyStream) RemoteAddr() net.Addr { return s.remote }

func (s *http2ProxyStream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	_ = s.SetWriteDeadline(t)
	return nil
}

func (s *http2ProxyStream) SetReadDeadline(t time.Time) error {
	s.recvMu.Lock()
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	if s.recvClosed {
		s.recvMu.Unlock()
		return nil
	}
	s.readDeadline = t
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			s.recvCond.Broadcast()
		} else {
			s.readTimer = time.AfterFunc(d, func() {
				s.recvMu.Lock()
				s.recvCond.Broadcast()
				s.recvMu.Unlock()
			})
		}
	}
	s.recvMu.Unlock()
	return nil
}

func (s *http2ProxyStream) SetWriteDeadline(t time.Time) error {
	s.conn.mu.Lock()
	if s.writeTimer != nil {
		s.writeTimer.Stop()
		s.writeTimer = nil
	}
	if s.writeClosed || s.conn.closed {
		s.conn.mu.Unlock()
		return nil
	}
	s.writeDeadline = t
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			s.signalSend()
		} else {
			s.writeTimer = time.AfterFunc(d, func() {
				s.signalSend()
			})
		}
	}
	s.conn.mu.Unlock()
	return nil
}
