package dns

import (
	"bytes"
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

	tlsMu   sync.Mutex
	tlsPool []pooledTLSConn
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

	if u.Scheme == "https" && u.Host != "" {
		serverName := opts.Domain
		if serverName == "" {
			serverName = u.Hostname()
		}
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         serverName,
			},
			ForceAttemptHTTP2: true,
		}
		if opts.Hints&HintKeepAlive != 0 {
			transport.DialContext = (&net.Dialer{
				Timeout:   dnsDialTimeout,
				KeepAlive: dnsKeepAliveProbe,
			}).DialContext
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
}

// Lookup sends request to u using its configured transport protocol and options.
func (u *Upstream) Lookup(request []byte, tcpDial TCPDialFunc, tfoDial TFODialFunc) ([]byte, error) {
	switch u.URL.Scheme {
	case "udp":
		return lookupUDP(request, u.URL.Host, u.Options.Hints&HintDelay != 0, u.Options.DelayDur)
	case "tcp":
		return LookupTCP(request, u.URL.Host, tcpDial)
	case "tls":
		if u.Options.Hints&HintKeepAlive != 0 {
			return u.lookupTLSKeepAlive(request)
		}
		return LookupTLS(request, u.URL.Host)
	case "https":
		return u.lookupHTTPS(request)
	case "tfo":
		return LookupTFO(request, u.URL.Host, tfoDial)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnknownProtocol, u.URL.Scheme)
	}
}

func (u *Upstream) dialTLS() (net.Conn, error) {
	conf := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         u.Options.Domain,
	}
	dialer := &net.Dialer{
		Timeout:   dnsDialTimeout,
		KeepAlive: dnsKeepAliveProbe,
	}
	return tls.DialWithDialer(dialer, "tcp", u.URL.Host, conf)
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

func (u *Upstream) lookupTLSKeepAlive(request []byte) ([]byte, error) {
	if conn := u.getPooledTLSConn(); conn != nil {
		response, err := exchangeFramedDNS(conn, request)
		if err == nil {
			u.putPooledTLSConn(conn)
			return response, nil
		}
		conn.Close()
	}

	conn, err := u.dialTLS()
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

func (u *Upstream) lookupHTTPS(request []byte) ([]byte, error) {
	if u.httpClient == nil {
		return LookupHTTPS(request, u.URL, u.Options.Domain)
	}

	endpoint := fmt.Sprintf("https://%s%s", u.URL.Host, u.URL.Path)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewBuffer(request))
	if err != nil {
		return nil, err
	}

	req.Header.Add("Accept", "application/dns-message")
	req.Header.Add("Content-Type", "application/dns-message")

	resp, err := u.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return io.ReadAll(resp.Body)
}
