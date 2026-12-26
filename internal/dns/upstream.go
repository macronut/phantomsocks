package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type streamDialerContextKey struct{}

func withStreamDialer(ctx context.Context, fn StreamDialFunc) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, streamDialerContextKey{}, fn)
}

func streamDialerFromContext(ctx context.Context) StreamDialFunc {
	fn, _ := ctx.Value(streamDialerContextKey{}).(StreamDialFunc)
	return fn
}

// ErrUnknownProtocol is returned when an upstream uses an unsupported DNS URL scheme.
var ErrUnknownProtocol = errors.New("unknown dns protocol")

const (
	dnsDialTimeout    = 5 * time.Second
	dnsKeepAliveProbe = 30 * time.Second
	dotMaxIdleConns   = 8
	dotIdleTimeout    = 60 * time.Second
	dohMaxIdleConns   = 16
	dohIdleTimeout    = 90 * time.Second
)

// UpstreamParams holds structured parameters for constructing an Upstream instance.
type UpstreamParams struct {
	Name      string
	Protocol  string
	Address   string
	Hint      string
	ECS       string
	Domain    string
	PD        string
	BadSubnet string
	Fallback  string
	Delay     int
}

type pooledTLSConn struct {
	conn      net.Conn
	idleSince time.Time
}

// Upstream is a compiled, reusable upstream DNS client instance that can be
// shared across multiple outbounds.
type Upstream struct {
	Name       string
	Address    string
	URL        *url.URL
	Options    ServerOptions
	httpClient *http.Client
	tlsConf    *tls.Config

	tlsMu   sync.Mutex
	tlsPool []pooledTLSConn

	quicMu     sync.Mutex
	quicDialMu sync.Mutex
	quicConn   doqConn

	h3 doh3Client
}

// NewUpstream parses rawAddress (prepending fallbackScheme when rawAddress omits a scheme)
// into a reusable Upstream instance.
func NewUpstream(name, fallbackScheme, rawAddress string) (*Upstream, error) {
	return NewUpstreamWithParams(UpstreamParams{
		Name:     name,
		Protocol: fallbackScheme,
		Address:  rawAddress,
	})
}

// NewUpstreamWithParams builds a compiled Upstream from structured params plus any query options in Address.
func NewUpstreamWithParams(params UpstreamParams) (*Upstream, error) {
	rawURL := params.Address
	if rawURL != "" && !strings.Contains(rawURL, "://") && params.Protocol != "" {
		rawURL = params.Protocol + "://" + rawURL
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}

	var opts ServerOptions
	if u.RawQuery != "" {
		opts = ParseOptions(u.RawQuery)
	}

	if params.Hint != "" {
		opts.ApplyHints(params.Hint)
	}
	if params.ECS != "" {
		opts.ECS = params.ECS
	}
	if params.Domain != "" {
		opts.Domain = params.Domain
	}
	if params.PD != "" {
		opts.PD = params.PD
	}
	if params.BadSubnet != "" {
		_, opts.BadSubnet, _ = net.ParseCIDR(params.BadSubnet)
	}
	if params.Fallback != "" {
		opts.Fallback = net.ParseIP(params.Fallback)
	}
	if params.Delay > 0 {
		opts.Delay = params.Delay
	}
	opts.Compile()

	upstream := &Upstream{
		Name:    params.Name,
		Address: rawURL,
		URL:     u,
		Options: opts,
	}

	if u.Scheme == "tls" || u.Scheme == "https" || u.Scheme == "quic" {
		upstream.tlsConf = upstream.buildTLSConfig()
	}

	if u.Scheme == "https" && u.Host != "" {
		baseDialer := &net.Dialer{
			Timeout:   dnsDialTimeout,
			KeepAlive: dnsKeepAliveProbe,
		}
		serverName := upstream.tlsConf.ServerName
		transport := &http.Transport{
			TLSClientConfig:   upstream.tlsConf,
			ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if fn := streamDialerFromContext(ctx); fn != nil {
					return fn(ctx, addr, serverName)
				}
				return baseDialer.DialContext(ctx, network, addr)
			},
		}
		if opts.Hints&HintKeepAlive != 0 {
			transport.MaxIdleConns = dohMaxIdleConns
			transport.MaxIdleConnsPerHost = dohMaxIdleConns
			transport.IdleConnTimeout = dohIdleTimeout
		} else {
			transport.DisableKeepAlives = true
		}
		upstream.httpClient = &http.Client{
			Timeout:   dnsDialTimeout,
			Transport: transport,
		}
	}

	return upstream, nil
}

func (u *Upstream) buildTLSConfig() *tls.Config {
	serverName := u.Options.Domain
	if serverName == "" && u.URL != nil {
		serverName = u.URL.Hostname()
	}
	conf := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: u.Options.Hints&HintInsecure != 0,
		ClientSessionCache: tls.NewLRUClientSessionCache(64),
	}
	if u.URL != nil && u.URL.Scheme == "quic" {
		conf.NextProtos = []string{doqALPN}
	}
	return conf
}

func (u *Upstream) tlsConfig() *tls.Config {
	if u.tlsConf != nil {
		return u.tlsConf
	}
	return u.buildTLSConfig()
}

// String returns a redacted display address (or name when URL/address is empty) safe for logging.
func (u *Upstream) String() string {
	if u == nil {
		return ""
	}
	if u.URL != nil {
		redacted := *u.URL
		redacted.RawQuery = ""
		redacted.Fragment = ""
		return redacted.Redacted()
	}
	if u.Address != "" {
		return u.Address
	}
	return u.Name
}

// Close releases any idle pooled DoT or DoH connections held by u.
func (u *Upstream) Close() {
	if u == nil {
		return
	}
	if u.httpClient != nil {
		u.httpClient.CloseIdleConnections()
	}
	u.tlsMu.Lock()
	pool := u.tlsPool
	u.tlsPool = nil
	u.tlsMu.Unlock()
	for _, entry := range pool {
		entry.conn.Close()
	}
	u.quicMu.Lock()
	qconn := u.quicConn
	u.quicConn = nil
	u.quicMu.Unlock()
	if qconn != nil {
		_ = qconn.close()
	}
	u.h3.close()
}

// Lookup sends request to u using its configured transport protocol and options.
func (u *Upstream) Lookup(request []byte, dialers *Dialers) ([]byte, error) {
	switch u.URL.Scheme {
	case "udp":
		return lookupUDP(request, u.URL.Host, u.Options.Hints&HintDelay != 0, u.Options.DelayDur, dialers.udpDialer())
	case "tcp":
		return LookupTCP(request, u.URL.Host, dialers.tcpDialer())
	case "tls":
		if u.Options.Hints&HintKeepAlive != 0 {
			return u.lookupTLSKeepAlive(request, dialers)
		}
		return u.lookupTLSOnce(request, dialers)
	case "https":
		return u.lookupHTTPS(request, dialers)
	case "quic":
		return u.lookupQUIC(request, dialers.packetConnFunc())
	case "tfo":
		return LookupTFO(request, u.URL.Host, dialers.tfoDialer())
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnknownProtocol, u.URL.Scheme)
	}
}

func (u *Upstream) dialTLS(dialers *Dialers) (net.Conn, error) {
	addr := withDefaultPort(u.URL.Host, "853")
	tlsConf := u.tlsConfig()
	if fn := dialers.streamDialer(); fn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), dnsDialTimeout)
		defer cancel()
		rawConn, err := fn(ctx, addr, tlsConf.ServerName)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(rawConn, tlsConf.Clone())
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	dialer := &net.Dialer{
		Timeout:   dnsDialTimeout,
		KeepAlive: dnsKeepAliveProbe,
	}
	return tls.DialWithDialer(dialer, "tcp", addr, tlsConf)
}

func (u *Upstream) lookupTLSOnce(request []byte, dialers *Dialers) ([]byte, error) {
	conn, err := u.dialTLS(dialers)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return exchangeFramedDNS(conn, request)
}

func (u *Upstream) getPooledTLSConn() net.Conn {
	now := time.Now()
	u.tlsMu.Lock()
	defer u.tlsMu.Unlock()

	for len(u.tlsPool) > 0 {
		last := len(u.tlsPool) - 1
		entry := u.tlsPool[last]
		u.tlsPool = u.tlsPool[:last]
		if now.Sub(entry.idleSince) <= dotIdleTimeout {
			return entry.conn
		}
		entry.conn.Close()
	}
	return nil
}

func (u *Upstream) putPooledTLSConn(conn net.Conn) {
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return
	}
	u.tlsMu.Lock()
	if len(u.tlsPool) >= dotMaxIdleConns {
		u.tlsMu.Unlock()
		conn.Close()
		return
	}
	u.tlsPool = append(u.tlsPool, pooledTLSConn{conn: conn, idleSince: time.Now()})
	u.tlsMu.Unlock()
}

func exchangeFramedDNS(conn net.Conn, request []byte) ([]byte, error) {
	if err := conn.SetDeadline(time.Now().Add(dnsDialTimeout)); err != nil {
		return nil, err
	}

	frame := make([]byte, len(request)+2)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(request)))
	copy(frame[2:], request)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	response := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, response); err != nil {
		return nil, err
	}
	return response, nil
}

func (u *Upstream) lookupTLSKeepAlive(request []byte, dialers *Dialers) ([]byte, error) {
	if conn := u.getPooledTLSConn(); conn != nil {
		response, err := exchangeFramedDNS(conn, request)
		if err == nil {
			u.putPooledTLSConn(conn)
			return response, nil
		}
		conn.Close()
	}

	conn, err := u.dialTLS(dialers)
	if err != nil {
		return nil, err
	}
	response, err := exchangeFramedDNS(conn, request)
	if err != nil {
		conn.Close()
		return nil, err
	}
	u.putPooledTLSConn(conn)
	return response, nil
}

func (u *Upstream) dohAddress() string {
	return withDefaultPort(u.URL.Host, "443")
}

func (u *Upstream) shouldUseHTTP3(dialers *Dialers) bool {
	if !doh3Supported {
		return false
	}
	if u.Options.Hints&HintHTTP3 != 0 {
		return true
	}
	if dialers != nil && dialers.PreferHTTP3 != nil {
		return dialers.PreferHTTP3(u.dohAddress(), u.tlsConfig().ServerName)
	}
	return false
}

func newDoHRequest(u *url.URL, request []byte) (*http.Request, error) {
	endpoint := fmt.Sprintf("https://%s%s", u.Host, u.Path)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewBuffer(request))
	if err != nil {
		return nil, err
	}
	req.Header.Add("Accept", "application/dns-message")
	req.Header.Add("Content-Type", "application/dns-message")
	return req, nil
}

func (u *Upstream) lookupHTTPS(request []byte, dialers *Dialers) ([]byte, error) {
	if u.shouldUseHTTP3(dialers) {
		return u.lookupHTTPS3(request, dialers)
	}
	if u.httpClient == nil {
		return lookupHTTPS(request, u.URL, u.tlsConfig())
	}

	req, err := newDoHRequest(u.URL, request)
	if err != nil {
		return nil, err
	}
	if fn := dialers.streamDialer(); fn != nil {
		req = req.WithContext(withStreamDialer(req.Context(), fn))
	}

	resp, err := u.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return readDoHResponse(resp)
}
