//go:build quicgo

package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/quic"
	"github.com/macronut/phantomsocks/internal/resolver"
)

// ErrHTTP3NotEnabled is defined for API parity with the stub build.
var ErrHTTP3NotEnabled = errors.New("HTTP/3 proxy support requires building with -tags quicgo")

const (
	http3ConnectUDPProtocol   = "connect-udp"
	http3UDPDatagramContextID = uint64(0)

	http3DefaultHandshakeTimeout = 10 * time.Second
	http3DefaultIdleTimeout      = 60 * time.Second
	http3DefaultKeepAlive        = 25 * time.Second
	http3NoErrorCode             = quicgo.ApplicationErrorCode(http3.ErrCodeNoError)
)

var (
	http3ClientsMu      sync.RWMutex
	http3Clients        = make(map[*config.Outbound]*http3Client)
	http3OpenPacketConn = resolver.OpenOuterQUICPacketConn
)

func init() {
	config.RegisterOutboundCloser(closeAllHTTP3Clients)
}

// HTTP3Supported reports whether this binary was built with HTTP/3 proxy support (RFC 9114 + RFC 9298).
func HTTP3Supported() bool {
	return true
}

func closeAllHTTP3Clients() {
	http3ClientsMu.Lock()
	clients := http3Clients
	http3Clients = make(map[*config.Outbound]*http3Client)
	http3ClientsMu.Unlock()

	for _, cl := range clients {
		_ = cl.Close()
	}
}

func getOrCreateHTTP3Client(outbound *config.Outbound) (*http3Client, error) {
	http3ClientsMu.RLock()
	cl, ok := http3Clients[outbound]
	http3ClientsMu.RUnlock()
	if ok {
		return cl, nil
	}

	http3ClientsMu.Lock()
	defer http3ClientsMu.Unlock()

	if cl, ok := http3Clients[outbound]; ok {
		return cl, nil
	}
	cl, err := newHTTP3Client(outbound)
	if err != nil {
		return nil, err
	}
	http3Clients[outbound] = cl
	return cl, nil
}

func dialHTTP3ProxyTCP(outbound *config.Outbound, host string, port int, header []byte) (net.Conn, packet.PacketSender, error) {
	cl, err := getOrCreateHTTP3Client(outbound)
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

func dialHTTP3ProxyUDP(outbound *config.Outbound, host string, port int, deadline time.Time) (net.Conn, error) {
	cl, err := getOrCreateHTTP3Client(outbound)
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

func newHTTP3Client(outbound *config.Outbound) (*http3Client, error) {
	host, port, authority, udpTmpl, err := parseHTTPProxyAddress(outbound.Address)
	if err != nil {
		return nil, err
	}
	var timeout time.Duration
	if outbound.Timeout > 0 {
		timeout = time.Millisecond * time.Duration(outbound.Timeout)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &http3Client{
		host:          host,
		port:          port,
		authority:     authority,
		udpTemplate:   udpTmpl,
		device:        outbound.Device,
		authorization: outbound.Authorization,
		insecure:      outbound.Hints.TLS&config.TLSHintInsecure != 0,
		timeout:       timeout,
		quicOptions:   outbound.QUICWriteOptions(),
		quicFragment:  outbound.Hints.QUIC&config.QUICHintFrag != 0,
		ctx:           ctx,
		cancel:        cancel,
	}, nil
}

type http3Client struct {
	host          string
	port          int
	authority     string
	udpTemplate   string
	device        string
	authorization string
	insecure      bool
	timeout       time.Duration
	quicOptions   quic.WriteOptions
	quicFragment  bool

	ctx      context.Context
	cancel   context.CancelFunc
	stopOnce sync.Once

	dialMu  sync.Mutex
	mu      sync.RWMutex
	current *http3Session
}

type http3Session struct {
	pconn  net.PacketConn
	tr     *quicgo.Transport
	qconn  *quicgo.Conn
	h3Conn *http3.ClientConn

	closeOnce sync.Once
}

func (s *http3Session) alive() bool {
	select {
	case <-s.qconn.Context().Done():
		return false
	default:
		return true
	}
}

func (s *http3Session) close() {
	s.closeOnce.Do(func() {
		if s.h3Conn != nil {
			_ = s.h3Conn.CloseWithError(http3NoErrorCode, "")
		}
		if s.qconn != nil {
			_ = s.qconn.CloseWithError(0, "")
		}
		if s.pconn != nil {
			_ = s.pconn.Close()
		}
		if s.tr != nil {
			_ = s.tr.Close()
		}
	})
}

func (c *http3Client) handshakeTimeout() time.Duration {
	if c.timeout > 0 && c.timeout < http3DefaultHandshakeTimeout {
		return c.timeout
	}
	return http3DefaultHandshakeTimeout
}

func (c *http3Client) tlsConfig() *tls.Config {
	cfg := &tls.Config{
		NextProtos:         []string{http3.NextProtoH3},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: c.insecure,
	}
	if net.ParseIP(c.host) == nil {
		cfg.ServerName = c.host
	}
	return cfg
}

func (c *http3Client) activeSession() *http3Session {
	c.mu.RLock()
	sess := c.current
	c.mu.RUnlock()
	if sess != nil && sess.alive() {
		return sess
	}
	return nil
}

func (c *http3Client) ensureSession(ctx context.Context) (*http3Session, error) {
	if err := c.ctx.Err(); err != nil {
		return nil, net.ErrClosed
	}
	if sess := c.activeSession(); sess != nil {
		return sess, nil
	}

	c.dialMu.Lock()
	defer c.dialMu.Unlock()

	if err := c.ctx.Err(); err != nil {
		return nil, net.ErrClosed
	}
	if sess := c.activeSession(); sess != nil {
		return sess, nil
	}

	c.mu.Lock()
	prev := c.current
	c.current = nil
	c.mu.Unlock()
	if prev != nil {
		prev.close()
	}

	dialCtx, cancel := context.WithTimeout(ctx, c.handshakeTimeout())
	defer cancel()
	stopWatch := context.AfterFunc(c.ctx, cancel)
	defer stopWatch()

	pconn, remoteAddr, err := http3OpenPacketConn(dialCtx, c.host, c.port, c.device, c.quicOptions, c.quicFragment)
	if err != nil {
		return nil, fmt.Errorf("open http3 proxy UDP socket for %s:%d: %w", c.host, c.port, err)
	}

	tr := &quicgo.Transport{Conn: pconn}
	qcfg := &quicgo.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: c.handshakeTimeout(),
		MaxIdleTimeout:       http3DefaultIdleTimeout,
		KeepAlivePeriod:      http3DefaultKeepAlive,
	}

	qconn, err := tr.Dial(dialCtx, remoteAddr, c.tlsConfig(), qcfg)
	if err != nil {
		_ = pconn.Close()
		_ = tr.Close()
		return nil, fmt.Errorf("dial http3 proxy %s: %w", remoteAddr, err)
	}

	h3Tr := &http3.Transport{EnableDatagrams: true}
	h3Conn := h3Tr.NewClientConn(qconn)

	select {
	case <-h3Conn.ReceivedSettings():
	case <-dialCtx.Done():
		_ = h3Conn.CloseWithError(http3NoErrorCode, "")
		_ = qconn.CloseWithError(0, "")
		_ = pconn.Close()
		_ = tr.Close()
		return nil, fmt.Errorf("wait for http3 proxy SETTINGS: %w", dialCtx.Err())
	case <-qconn.Context().Done():
		_ = h3Conn.CloseWithError(http3NoErrorCode, "")
		_ = pconn.Close()
		_ = tr.Close()
		return nil, fmt.Errorf("http3 proxy closed before SETTINGS: %w", context.Cause(qconn.Context()))
	}

	sess := &http3Session{
		pconn:  pconn,
		tr:     tr,
		qconn:  qconn,
		h3Conn: h3Conn,
	}

	go func() {
		<-qconn.Context().Done()
		sess.close()
	}()

	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		sess.close()
		return nil, net.ErrClosed
	}
	c.current = sess
	c.mu.Unlock()
	return sess, nil
}

// DialTCP establishes a TCP tunnel via RFC 9114 Section 4.4 HTTP/3 CONNECT.
func (c *http3Client) DialTCP(ctx context.Context, host string, port int) (net.Conn, error) {
	if host == "" || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid CONNECT target %q:%d", host, port)
	}
	sess, err := c.ensureSession(ctx)
	if err != nil {
		return nil, err
	}

	reqStream, err := sess.h3Conn.OpenRequestStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("open http3 CONNECT stream: %w", err)
	}

	targetAuthority := net.JoinHostPort(netutil.CleanHost(host), strconv.Itoa(port))
	req := (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: targetAuthority},
		Host:   targetAuthority,
		Header: make(http.Header),
	}).WithContext(ctx)
	if c.authorization != "" {
		req.Header.Set("Proxy-Authorization", c.authorization)
	}

	stopWatch := context.AfterFunc(ctx, func() {
		reqStream.CancelRead(0)
		reqStream.CancelWrite(0)
	})
	if err := reqStream.SendRequestHeader(req); err != nil {
		stopWatch()
		reqStream.CancelRead(0)
		_ = reqStream.Close()
		return nil, fmt.Errorf("send http3 CONNECT %s: %w", targetAuthority, err)
	}

	resp, err := reqStream.ReadResponse()
	stopWatch()
	if err != nil {
		reqStream.CancelRead(0)
		_ = reqStream.Close()
		return nil, fmt.Errorf("read http3 CONNECT response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		reqStream.CancelRead(0)
		_ = reqStream.Close()
		return nil, fmt.Errorf("http3 CONNECT %s rejected with HTTP %d", targetAuthority, resp.StatusCode)
	}

	return &http3TCPConn{
		stream: reqStream,
		local:  sess.h3Conn.LocalAddr(),
		remote: http3ProxyAddr{network: "tcp", addr: targetAuthority},
	}, nil
}

// DialUDP establishes a UDP tunnel via RFC 9298 CONNECT-UDP over HTTP/3 Datagrams.
func (c *http3Client) DialUDP(ctx context.Context, host string, port int) (net.Conn, error) {
	targetURL, err := expandConnectUDPURI(c.authority, c.udpTemplate, host, port)
	if err != nil {
		return nil, err
	}

	sess, err := c.ensureSession(ctx)
	if err != nil {
		return nil, err
	}

	settings := sess.h3Conn.Settings()
	if !settings.EnableExtendedConnect {
		return nil, errors.New("http3 proxy does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220)")
	}
	if !settings.EnableDatagrams {
		return nil, errors.New("http3 proxy does not advertise SETTINGS_H3_DATAGRAM (RFC 9297)")
	}

	reqStream, err := sess.h3Conn.OpenRequestStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("open connect-udp stream: %w", err)
	}

	req := (&http.Request{
		Method: http.MethodConnect,
		Proto:  http3ConnectUDPProtocol,
		URL:    targetURL,
		Host:   targetURL.Host,
		Header: make(http.Header),
	}).WithContext(ctx)
	req.Header.Set(http3.CapsuleProtocolHeader, "?1")
	if c.authorization != "" {
		req.Header.Set("Proxy-Authorization", c.authorization)
	}

	stopWatch := context.AfterFunc(ctx, func() {
		reqStream.CancelRead(0)
		reqStream.CancelWrite(0)
	})
	if err := reqStream.SendRequestHeader(req); err != nil {
		stopWatch()
		reqStream.CancelRead(0)
		_ = reqStream.Close()
		return nil, fmt.Errorf("send connect-udp request: %w", err)
	}

	resp, err := reqStream.ReadResponse()
	stopWatch()
	if err != nil {
		reqStream.CancelRead(0)
		_ = reqStream.Close()
		return nil, fmt.Errorf("read connect-udp response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		reqStream.CancelRead(0)
		_ = reqStream.Close()
		return nil, fmt.Errorf("connect-udp rejected with HTTP %d", resp.StatusCode)
	}
	capsuleOK, err := quic.ParseCapsuleProtocolHeader(resp.Header.Values(http3.CapsuleProtocolHeader))
	if err != nil || !capsuleOK {
		reqStream.CancelRead(0)
		_ = reqStream.Close()
		if err != nil {
			return nil, fmt.Errorf("connect-udp response: %w", err)
		}
		return nil, errors.New("connect-udp response rejected Capsule-Protocol (?0)")
	}

	targetAuthority := net.JoinHostPort(netutil.CleanHost(host), strconv.Itoa(port))
	connCtx, connCancel := context.WithCancel(c.ctx)
	uc := &http3UDPConn{
		stream: reqStream,
		local:  sess.h3Conn.LocalAddr(),
		remote: http3ProxyAddr{network: "udp", addr: targetAuthority},
		ctx:    connCtx,
		cancel: connCancel,
	}

	go uc.drainCapsules()
	return uc, nil
}

func (c *http3Client) Close() error {
	c.stopOnce.Do(func() {
		c.cancel()
		c.dialMu.Lock()
		c.mu.Lock()
		prev := c.current
		c.current = nil
		c.mu.Unlock()
		c.dialMu.Unlock()
		if prev != nil {
			prev.close()
		}
	})
	return nil
}

type http3ProxyAddr struct {
	network string
	addr    string
}

func (a http3ProxyAddr) Network() string { return a.network }
func (a http3ProxyAddr) String() string  { return a.addr }

type http3TCPConn struct {
	stream    *http3.RequestStream
	local     net.Addr
	remote    net.Addr
	closeOnce sync.Once
}

func (c *http3TCPConn) Read(b []byte) (int, error)         { return c.stream.Read(b) }
func (c *http3TCPConn) Write(b []byte) (int, error)        { return c.stream.Write(b) }
func (c *http3TCPConn) LocalAddr() net.Addr                { return c.local }
func (c *http3TCPConn) RemoteAddr() net.Addr               { return c.remote }
func (c *http3TCPConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *http3TCPConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *http3TCPConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

func (c *http3TCPConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.stream.CancelRead(0)
		err = c.stream.Close()
	})
	return err
}

type http3UDPConn struct {
	stream *http3.RequestStream
	local  net.Addr
	remote net.Addr

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once

	deadlineMu    sync.Mutex
	closed        bool
	readDeadline  time.Time
	writeDeadline time.Time
	readCtx       context.Context
	readCancel    context.CancelFunc
	readTimer     *time.Timer

	writeMu  sync.Mutex
	frameBuf []byte
}

func (c *http3UDPConn) drainCapsules() {
	parser := http3.NewCapsuleParser(c.stream)
	for {
		_, cr, err := parser.Next()
		if err != nil {
			c.cancel()
			return
		}
		if _, err := io.Copy(io.Discard, cr); err != nil {
			c.cancel()
			return
		}
	}
}

func (c *http3UDPConn) ensureReadCtxLocked() context.Context {
	if c.readCtx == nil || c.readCtx.Err() != nil {
		if c.readCancel != nil {
			c.readCancel()
		}
		c.readCtx, c.readCancel = context.WithCancel(c.ctx)
	}
	return c.readCtx
}

func (c *http3UDPConn) Read(b []byte) (int, error) {
	for {
		if c.ctx.Err() != nil {
			return 0, net.ErrClosed
		}
		c.deadlineMu.Lock()
		dl := c.readDeadline
		if !dl.IsZero() && !time.Now().Before(dl) {
			c.deadlineMu.Unlock()
			return 0, http3TimeoutError{}
		}
		rctx := c.ensureReadCtxLocked()
		c.deadlineMu.Unlock()

		dg, err := c.stream.ReceiveDatagram(rctx)
		if err != nil {
			if c.ctx.Err() != nil {
				return 0, net.ErrClosed
			}
			c.deadlineMu.Lock()
			dl = c.readDeadline
			c.deadlineMu.Unlock()
			if !dl.IsZero() && !time.Now().Before(dl) {
				return 0, http3TimeoutError{}
			}
			if errors.Is(err, context.DeadlineExceeded) {
				return 0, http3TimeoutError{}
			}
			if errors.Is(err, context.Canceled) {
				if rctx.Err() != nil {
					// Deadline was updated or extended concurrently; retry with refreshed context.
					continue
				}
				// Underlying QUIC connection or stream context was canceled externally.
				return 0, net.ErrClosed
			}
			return 0, err
		}

		// RFC 9298 Section 5: Context ID = 0 carries raw UDP payload; ignore non-zero Context IDs.
		cid, n, err := quicvarint.Parse(dg)
		if err != nil || cid != http3UDPDatagramContextID {
			continue
		}
		return copy(b, dg[n:]), nil
	}
}

func (c *http3UDPConn) Write(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	c.deadlineMu.Lock()
	dl := c.writeDeadline
	c.deadlineMu.Unlock()
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, http3TimeoutError{}
	}

	c.writeMu.Lock()
	c.frameBuf = quicvarint.Append(c.frameBuf[:0], http3UDPDatagramContextID)
	c.frameBuf = append(c.frameBuf, p...)
	err := c.stream.SendDatagram(c.frameBuf)
	c.writeMu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *http3UDPConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.deadlineMu.Lock()
		c.closed = true
		if c.readTimer != nil {
			c.readTimer.Stop()
			c.readTimer = nil
		}
		if c.readCancel != nil {
			c.readCancel()
		}
		c.deadlineMu.Unlock()
		c.cancel()
		c.stream.CancelRead(0)
		err = c.stream.Close()
	})
	return err
}

func (c *http3UDPConn) LocalAddr() net.Addr  { return c.local }
func (c *http3UDPConn) RemoteAddr() net.Addr { return c.remote }

func (c *http3UDPConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *http3UDPConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.readDeadline = t
	if c.readTimer != nil {
		c.readTimer.Stop()
	}
	if c.closed || t.IsZero() {
		return nil
	}
	d := time.Until(t)
	if d <= 0 {
		if c.readCancel != nil {
			c.readCancel()
		}
		return nil
	}
	if c.readTimer == nil {
		c.readTimer = time.AfterFunc(d, func() {
			c.deadlineMu.Lock()
			if !c.readDeadline.IsZero() {
				if rem := time.Until(c.readDeadline); rem > 0 {
					if c.readTimer != nil {
						c.readTimer.Reset(rem)
					}
				} else if c.readCancel != nil {
					c.readCancel()
				}
			}
			c.deadlineMu.Unlock()
		})
	} else {
		c.readTimer.Reset(d)
	}
	return nil
}

func (c *http3UDPConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return nil
}

type http3TimeoutError struct{}

func (http3TimeoutError) Error() string   { return "i/o timeout" }
func (http3TimeoutError) Timeout() bool   { return true }
func (http3TimeoutError) Temporary() bool { return true }
