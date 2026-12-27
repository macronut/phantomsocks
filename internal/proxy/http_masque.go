package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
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

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/quic"
	"github.com/macronut/phantomsocks/internal/resolver"
)

const (
	connectUDPProtocol        = "connect-udp"
	defaultConnectUDPTemplate = "/.well-known/masque/udp/{target_host}/{target_port}/"
	connectUDPDatagramCtxID   = uint64(0)
	capsuleProtocolHeaderName = "Capsule-Protocol"
	capsuleTypeDatagram       = uint64(0x00)
	maxConnectUDPCapsuleSize  = 65535 + 16
	maxConnectUDPDiscardSize  = 1 << 20
)

var http1OpenOuterConn = resolver.OpenOuterTCPConn

// parseHTTPProxyAddress parses an HTTPS/HTTP2/HTTP3 proxy address or RFC 9298 URI Template.
func parseHTTPProxyAddress(raw string) (host string, port int, authority string, udpTemplate string, err error) {
	return parseHTTPProxyAddressWithScheme(raw, "https")
}

// parseHTTPProxyAddressWithScheme parses an HTTP proxy address or RFC 9298 URI Template.
// Shorthand "host", "host:port", or "<scheme>://host[:port][/]" uses the default
// RFC 9298 template "/.well-known/masque/udp/{target_host}/{target_port}/".
func parseHTTPProxyAddressWithScheme(raw, defaultScheme string) (host string, port int, authority string, udpTemplate string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, "", "", errors.New("http proxy requires an address or RFC 9298 URI template")
	}
	if !strings.Contains(s, "://") {
		s = defaultScheme + "://" + s
	}

	hasHostVar := strings.Contains(s, "{target_host}")
	hasPortVar := strings.Contains(s, "{target_port}")
	sanitized := strings.ReplaceAll(strings.ReplaceAll(s, "{target_host}", "target-host"), "{target_port}", "443")
	if strings.ContainsAny(sanitized, "{}") {
		return "", 0, "", "", fmt.Errorf("unsupported URI template variables in %q", raw)
	}

	u, err := url.Parse(sanitized)
	if err != nil {
		return "", 0, "", "", fmt.Errorf("invalid http proxy address %q: %w", raw, err)
	}
	if defaultScheme == "https" {
		if !strings.EqualFold(u.Scheme, "https") {
			return "", 0, "", "", fmt.Errorf("http proxy address %q must use https scheme", raw)
		}
	} else {
		if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
			return "", 0, "", "", fmt.Errorf("http proxy address %q must use http or https scheme", raw)
		}
	}
	host = u.Hostname()
	if host == "" {
		return "", 0, "", "", fmt.Errorf("http proxy address %q missing host", raw)
	}
	port = 443
	if strings.EqualFold(u.Scheme, "http") {
		port = 80
	}
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, "", "", fmt.Errorf("invalid http proxy port %q in %q", portStr, raw)
		}
		port = p
	}
	authority = u.Host
	if u.Port() == "" && net.ParseIP(host) != nil && strings.Contains(host, ":") && !strings.HasPrefix(authority, "[") {
		authority = "[" + host + "]"
	}

	switch {
	case hasHostVar || hasPortVar:
		if !hasHostVar || !hasPortVar {
			return "", 0, "", "", fmt.Errorf("RFC 9298 URI template %q must contain both {target_host} and {target_port}", raw)
		}
		afterScheme := s[strings.Index(s, "://")+3:]
		if idx := strings.IndexByte(afterScheme, '/'); idx >= 0 {
			udpTemplate = afterScheme[idx:]
		} else {
			udpTemplate = defaultConnectUDPTemplate
		}
	case u.Path == "" || u.Path == "/":
		udpTemplate = defaultConnectUDPTemplate
	default:
		return "", 0, "", "", fmt.Errorf("custom RFC 9298 URI template %q must contain {target_host} and {target_port}", raw)
	}

	return host, port, authority, udpTemplate, nil
}

// escapeRFC6570Simple encodes s per RFC 6570 Section 3.2.2 / RFC 9298 Section 3
// (keeping RFC 3986 unreserved characters unescaped, percent-encoding others such as IPv6 ':').
func escapeRFC6570Simple(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func expandConnectUDPURI(authority, tmpl, targetHost string, targetPort int) (*url.URL, error) {
	if targetHost == "" || targetPort <= 0 || targetPort > 65535 {
		return nil, fmt.Errorf("invalid connect-udp target %q:%d", targetHost, targetPort)
	}
	cleanHost := netutil.CleanHost(targetHost)
	encodedHost := escapeRFC6570Simple(cleanHost)
	encodedPort := strconv.Itoa(targetPort)

	expanded := strings.ReplaceAll(tmpl, "{target_host}", encodedHost)
	expanded = strings.ReplaceAll(expanded, "{target_port}", encodedPort)

	rawPath, rawQuery, _ := strings.Cut(expanded, "?")
	unescapedPath, err := url.PathUnescape(rawPath)
	if err != nil {
		return nil, fmt.Errorf("invalid expanded connect-udp path %q: %w", rawPath, err)
	}
	return &url.URL{
		Scheme:   "https",
		Host:     authority,
		Path:     unescapedPath,
		RawPath:  rawPath,
		RawQuery: rawQuery,
	}, nil
}

// NewCapsuleConnectUDPConn wraps conn (reading from r to preserve any buffered bytes) as a
// net.Conn carrying RFC 9298 UDP payloads in RFC 9297 DATAGRAM capsules (Type 0x00, Context ID 0).
func NewCapsuleConnectUDPConn(conn net.Conn, r io.Reader, remote net.Addr) net.Conn {
	return &capsuleConnectUDPConn{
		conn:   conn,
		parser: quic.NewCapsuleParserSize(r, 4096),
		remote: remote,
	}
}

// HeaderContainsToken reports whether any comma-separated value in values matches token case-insensitively.
func HeaderContainsToken(values []string, token string) bool {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

type httpProxyAddr struct {
	network string
	addr    string
}

func (a httpProxyAddr) Network() string { return a.network }
func (a httpProxyAddr) String() string  { return a.addr }

// capsuleConnectUDPConn wraps an HTTP/1.1 or HTTP/2 stream carrying RFC 9298
// UDP payloads inside RFC 9297 Section 3.5 DATAGRAM capsules (Type 0x00, Context ID 0).
type capsuleConnectUDPConn struct {
	conn     net.Conn
	parser   *quic.CapsuleParser
	remote   net.Addr
	writeMu  sync.Mutex
	writeBuf []byte
}

func (c *capsuleConnectUDPConn) Read(p []byte) (int, error) {
	for {
		ct, cr, err := c.parser.Next()
		if err != nil {
			return 0, err
		}
		if ct != capsuleTypeDatagram || cr.N > maxConnectUDPCapsuleSize {
			if cr.N > maxConnectUDPDiscardSize {
				return 0, fmt.Errorf("connect-udp capsule too large to discard: %d bytes", cr.N)
			}
			if _, err := io.Copy(io.Discard, cr); err != nil {
				return 0, err
			}
			continue
		}
		cid, err := quic.ReadVarintFromReader(cr)
		if err != nil {
			if (err == io.EOF || err == io.ErrUnexpectedEOF) && cr.N == 0 {
				continue
			}
			if err == io.EOF {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		if cid != connectUDPDatagramCtxID {
			if _, err := io.Copy(io.Discard, cr); err != nil {
				return 0, err
			}
			continue
		}
		want := int(cr.N)
		toRead := min(len(p), want)
		if toRead == 0 {
			if cr.N > 0 {
				if _, err := io.Copy(io.Discard, cr); err != nil {
					return 0, err
				}
			}
			return 0, nil
		}
		n, err := io.ReadFull(cr, p[:toRead])
		if err != nil {
			return 0, err
		}
		if cr.N > 0 {
			if _, err := io.Copy(io.Discard, cr); err != nil {
				return 0, err
			}
		}
		return n, nil
	}
}

func (c *capsuleConnectUDPConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	// RFC 9297 DATAGRAM capsule (0x00) + RFC 9298 Context ID (0) + UDP payload.
	payloadLen := 1 + len(p) // Context ID 0 encodes to 1 byte (0x00).
	buf := quic.AppendVarint(c.writeBuf[:0], capsuleTypeDatagram)
	buf = quic.AppendVarint(buf, uint64(payloadLen))
	buf = quic.AppendVarint(buf, connectUDPDatagramCtxID)
	buf = append(buf, p...)
	c.writeBuf = buf

	if _, err := c.conn.Write(buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *capsuleConnectUDPConn) Close() error                      { return c.conn.Close() }
func (c *capsuleConnectUDPConn) LocalAddr() net.Addr               { return c.conn.LocalAddr() }
func (c *capsuleConnectUDPConn) RemoteAddr() net.Addr              { return c.remote }
func (c *capsuleConnectUDPConn) SetDeadline(t time.Time) error     { return c.conn.SetDeadline(t) }
func (c *capsuleConnectUDPConn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }
func (c *capsuleConnectUDPConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

// dialHTTP1ProxyUDP establishes an RFC 9298 Section 3.4 CONNECT-UDP tunnel over
// HTTP/1.1 (plain or TLS) using GET + Upgrade: connect-udp and RFC 9297 DATAGRAM capsules.
func dialHTTP1ProxyUDP(outbound *config.Outbound, host string, port int, deadline time.Time) (net.Conn, error) {
	defaultScheme := "http"
	useTLS := outbound.IsHTTPSProxy()
	if useTLS {
		defaultScheme = "https"
	}
	proxyHost, proxyPort, authority, udpTmpl, err := parseHTTPProxyAddressWithScheme(outbound.Address, defaultScheme)
	if err != nil {
		return nil, err
	}
	targetURL, err := expandConnectUDPURI(authority, udpTmpl, host, port)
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

	outerTCP := masque.OuterTCPConfig{
		Device:  outbound.Device,
		MTU:     outbound.MTU,
		TTL:     outbound.TTL,
		MaxTTL:  outbound.MaxTTL,
		Timeout: outbound.Timeout,
		TCPHint: outbound.Hints.TCP,
		TLSHint: outbound.Hints.TLS,
	}
	rawConn, err := http1OpenOuterConn(ctx, proxyHost, proxyPort, outerTCP)
	if err != nil {
		return nil, fmt.Errorf("open http1 connect-udp TCP connection for %s:%d: %w", proxyHost, proxyPort, err)
	}

	conn := rawConn
	if useTLS {
		minTLS := uint16(tls.VersionTLS12)
		if outbound.Hints.TLS&config.TLSHintTLS13 != 0 {
			minTLS = tls.VersionTLS13
		}
		tlsCfg := &tls.Config{
			NextProtos:         []string{"http/1.1"},
			MinVersion:         minTLS,
			InsecureSkipVerify: outbound.Hints.TLS&config.TLSHintInsecure != 0,
			ClientSessionCache: proxyTLSSessionCache,
		}
		if net.ParseIP(proxyHost) == nil {
			tlsCfg.ServerName = proxyHost
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("http1 connect-udp TLS handshake %s:%d: %w", proxyHost, proxyPort, err)
		}
		conn = tlsConn
	}

	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", targetURL.RequestURI())
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", targetURL.Host)
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Upgrade: " + connectUDPProtocol + "\r\n")
	reqBuf.WriteString(capsuleProtocolHeaderName + ": ?1\r\n")
	if outbound.Authorization != "" {
		fmt.Fprintf(&reqBuf, "Proxy-Authorization: %s\r\n", outbound.Authorization)
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send http1 CONNECT-UDP upgrade: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read http1 CONNECT-UDP response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("http1 CONNECT-UDP rejected with HTTP %d", resp.StatusCode)
	}
	if !HeaderContainsToken(resp.Header.Values("Connection"), "upgrade") ||
		!HeaderContainsToken(resp.Header.Values("Upgrade"), connectUDPProtocol) {
		_ = conn.Close()
		return nil, errors.New("http1 CONNECT-UDP response missing Upgrade: connect-udp")
	}
	capsuleOK, err := quic.ParseCapsuleProtocolHeader(resp.Header.Values(capsuleProtocolHeaderName))
	if err != nil || !capsuleOK {
		_ = conn.Close()
		if err != nil {
			return nil, fmt.Errorf("http1 CONNECT-UDP response: %w", err)
		}
		return nil, errors.New("http1 CONNECT-UDP response rejected Capsule-Protocol (?0)")
	}

	_ = conn.SetDeadline(time.Time{})
	target := net.JoinHostPort(netutil.CleanHost(host), strconv.Itoa(port))
	return &capsuleConnectUDPConn{
		conn:   conn,
		parser: quic.NewCapsuleParser(br),
		remote: httpProxyAddr{network: "udp", addr: target},
	}, nil
}
