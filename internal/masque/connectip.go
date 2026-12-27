//go:build masque

package masque

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/quic"
	"github.com/macronut/phantomsocks/internal/tunnel"
)

const (
	defaultHandshakeTimeout = 10 * time.Second
	defaultIdleTimeout      = 60 * time.Second
	defaultKeepAlive        = 25 * time.Second
)

func openOuterStreamConn(
	ctx context.Context,
	custom StreamConnOpener,
	host string,
	port int,
	opts OuterTCPConfig,
) (net.Conn, error) {
	if custom != nil {
		return custom(ctx, host, port, opts)
	}
	if DefaultStreamConnOpener != nil {
		return DefaultStreamConnOpener(ctx, host, port, opts)
	}
	var (
		ip   net.IP
		zone string
	)
	if parsed := net.ParseIP(host); parsed != nil {
		ip = parsed
	} else {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		ip = ips[0].IP
		zone = ips[0].Zone
	}
	addr := ip.String()
	if zone != "" {
		addr += "%" + zone
	}
	dialer := &net.Dialer{
		Timeout:   defaultHandshakeTimeout,
		KeepAlive: 30 * time.Second,
	}
	if opts.Timeout > 0 && opts.Timeout != 65535 {
		dialer.Timeout = time.Millisecond * time.Duration(opts.Timeout)
	}
	if opts.Device != "" {
		localTCP, err := netutil.GetLocalTCPAddr(opts.Device, ip.To4() == nil)
		if err != nil {
			return nil, err
		}
		dialer.LocalAddr = localTCP
	}
	return dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
}

func parseClientPrivateKey(raw string) (crypto.Signer, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}

	var der []byte
	if block, _ := pem.Decode([]byte(s)); block != nil {
		der = block.Bytes
	} else {
		var err error
		if der, err = base64.StdEncoding.DecodeString(s); err != nil {
			if der, err = base64.RawStdEncoding.DecodeString(s); err != nil {
				return nil, fmt.Errorf("decode private_key: %w", err)
			}
		}
	}

	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("private_key does not implement crypto.Signer")
		}
		return signer, nil
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported private_key format (expected PEM or base64 DER PKCS#8/SEC1 EC private key)")
}

func buildSelfSignedClientCert(signer crypto.Signer) (tls.Certificate, error) {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create self-signed client certificate: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  signer,
	}, nil
}

type equalPublicKey interface {
	Equal(crypto.PublicKey) bool
}

func parsePinnedPublicKey(raw string) (equalPublicKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}

	var der []byte
	if block, _ := pem.Decode([]byte(s)); block != nil {
		der = block.Bytes
	} else {
		var err error
		if der, err = base64.StdEncoding.DecodeString(s); err != nil {
			if der, err = base64.RawStdEncoding.DecodeString(s); err != nil {
				return nil, fmt.Errorf("decode public_key: %w", err)
			}
		}
	}

	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse public_key (expected PEM or base64 DER SubjectPublicKeyInfo): %w", err)
	}
	eq, ok := pub.(equalPublicKey)
	if !ok {
		return nil, errors.New("unsupported public_key type")
	}
	return eq, nil
}

func buildTLSConfig(host, nextProto string, minVersion uint16, insecure bool, clientKey crypto.Signer, pinnedPubKey equalPublicKey) (*tls.Config, error) {
	cfg := &tls.Config{
		NextProtos:         []string{nextProto},
		MinVersion:         minVersion,
		InsecureSkipVerify: insecure,
	}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	if !insecure && pinnedPubKey != nil {
		// Pin the peer leaf certificate's public key instead of verifying against Web PKI roots.
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("tls: server sent no certificates")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("tls: parse server certificate: %w", err)
			}
			if !pinnedPubKey.Equal(cert.PublicKey) {
				return errors.New("tls: server public key does not match configured public_key")
			}
			return nil
		}
	}
	if clientKey != nil {
		cert, err := buildSelfSignedClientCert(clientKey)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// ConnectIPSupported reports whether this binary was built with RFC 9484 CONNECT-IP support.
func ConnectIPSupported() bool {
	return true
}

// NewConnectIP validates cfg and creates a lazy RFC 9484 CONNECT-IP over HTTP/3 tunnel endpoint.
func NewConnectIP(cfg ConnectIPConfig) (tunnel.Endpoint, error) {
	targetURL, host, port, err := parseConnectIPURI(cfg.Address)
	if err != nil {
		return nil, err
	}

	mtu := cfg.MTU
	if mtu == 0 {
		mtu = connectIPDefaultMTU
	}
	if mtu < connectIPMinMTU || mtu > connectIPMaxMTU {
		return nil, fmt.Errorf("connect-ip MTU %d must be between %d and %d", mtu, connectIPMinMTU, connectIPMaxMTU)
	}

	var (
		hintIP4      netip.Prefix
		hintIP6      netip.Prefix
		clientKey    crypto.Signer
		pinnedPubKey equalPublicKey
	)
	if cfg.Settings != nil {
		if hintIP4, err = parseOptionalTunnelIPv4(cfg.Settings.IP4Addr); err != nil {
			return nil, fmt.Errorf("connect-ip: %w", err)
		}
		if hintIP6, err = parseOptionalTunnelIPv6(cfg.Settings.IP6Addr); err != nil {
			return nil, fmt.Errorf("connect-ip: %w", err)
		}
		if strings.TrimSpace(cfg.Settings.URI) != "" {
			targetURL, err = parseConnectIPRequestURI(cfg.Settings.URI)
			if err != nil {
				return nil, fmt.Errorf("connect-ip: %w", err)
			}
		}
	}
	if clientKey, err = parseClientPrivateKey(cfg.PrivateKey); err != nil {
		return nil, fmt.Errorf("connect-ip: %w", err)
	}
	if pinnedPubKey, err = parsePinnedPublicKey(cfg.PublicKey); err != nil {
		return nil, fmt.Errorf("connect-ip: %w", err)
	}

	reqIPv4, reqIPv6 := cfg.IPv4, cfg.IPv6
	if !reqIPv4 && !reqIPv6 {
		switch {
		case hintIP4.IsValid() && !hintIP6.IsValid():
			reqIPv4 = true
		case hintIP6.IsValid() && !hintIP4.IsValid():
			reqIPv6 = true
		default:
			reqIPv4 = true
			reqIPv6 = true
		}
	}

	useHTTP2 := cfg.HTTP2 && !cfg.HTTP3
	if !ConnectIPHTTP3Supported() {
		if cfg.HTTP3 && !cfg.HTTP2 {
			return nil, ErrConnectIPHTTP3NotEnabled
		}
		useHTTP2 = true
	}

	outerTCP := cfg.OuterTCP
	if outerTCP.Device == "" {
		outerTCP.Device = cfg.Device
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &ConnectIPEndpoint{
		name:           cfg.Name,
		device:         cfg.Device,
		targetURL:      targetURL,
		host:           host,
		sni:            cfg.SNI,
		port:           port,
		mtu:            mtu,
		authorization:  cfg.Authorization,
		clientKey:      clientKey,
		pinnedPubKey:   pinnedPubKey,
		insecure:       cfg.Insecure,
		http2:          useHTTP2,
		reqIPv4:        reqIPv4,
		reqIPv6:        reqIPv6,
		hintIP4:        hintIP4,
		hintIP6:        hintIP6,
		keepAlive:      cfg.KeepAlive,
		timeout:        cfg.Timeout,
		quicOptions:    cfg.QUICOptions,
		quicFragment:   cfg.QUICFragment,
		outerTCP:       outerTCP,
		openPacketConn: cfg.OpenPacketConn,
		openStreamConn: cfg.OpenStreamConn,
		ctx:            ctx,
		cancel:         cancel,
	}, nil
}

// ConnectIPEndpoint implements tunnel.Endpoint over an RFC 9484 CONNECT-IP HTTP/3 or HTTP/2 tunnel.
type ConnectIPEndpoint struct {
	name           string
	device         string
	targetURL      *url.URL
	host           string
	sni            string
	port           int
	mtu            int
	authorization  string
	clientKey      crypto.Signer
	pinnedPubKey   equalPublicKey
	insecure       bool
	http2          bool
	reqIPv4        bool
	reqIPv6        bool
	hintIP4        netip.Prefix
	hintIP6        netip.Prefix
	keepAlive      bool
	timeout        time.Duration
	quicOptions    quic.WriteOptions
	quicFragment   bool
	outerTCP       OuterTCPConfig
	openPacketConn PacketConnOpener
	openStreamConn StreamConnOpener

	ctx      context.Context
	cancel   context.CancelFunc
	stopOnce sync.Once

	dialMu  sync.Mutex
	mu      sync.RWMutex
	current *connectIPSession
}

type connectIPSession struct {
	stack *connectIPStack

	capsuleReader io.Reader
	capsuleWriter io.Writer
	writeMu       sync.Mutex
	writeBuf      []byte

	sendDatagram func([]byte) error
	recvDatagram func(context.Context) ([]byte, error)

	closeTransport func()

	cancel context.CancelFunc
	done   chan struct{}

	readyOnce sync.Once
	ready     chan struct{}

	errMu sync.Mutex
	err   error
}

func (s *connectIPSession) setErr(err error) {
	if err == nil {
		return
	}
	s.errMu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.errMu.Unlock()
}

func (s *connectIPSession) sessionErr() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

func (s *connectIPSession) alive() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *connectIPSession) writeCapsule(ct capsuleType, value []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.writeBuf = quic.AppendCapsule(s.writeBuf[:0], ct, value)
	_, err := s.capsuleWriter.Write(s.writeBuf)
	return err
}

func (s *connectIPSession) close() {
	s.cancel()
	if s.closeTransport != nil {
		s.closeTransport()
	}
	<-s.done
	if s.stack != nil {
		s.stack.Close()
	}
}

func (m *ConnectIPEndpoint) activeSession() *connectIPSession {
	m.mu.RLock()
	sess := m.current
	m.mu.RUnlock()
	if sess != nil && sess.alive() {
		return sess
	}
	return nil
}

func (m *ConnectIPEndpoint) detachSession(target *connectIPSession) *connectIPSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	if target != nil && m.current != target {
		return nil
	}
	prev := m.current
	m.current = nil
	return prev
}

func (m *ConnectIPEndpoint) handshakeTimeout() time.Duration {
	if m.timeout > 0 && m.timeout < defaultHandshakeTimeout {
		return m.timeout
	}
	return defaultHandshakeTimeout
}

func (m *ConnectIPEndpoint) hasStaticAddresses() bool {
	return m.hintIP4.IsValid() || m.hintIP6.IsValid()
}

func (m *ConnectIPEndpoint) staticPrefixesAndRoutes() ([]netip.Prefix, []ipAddressRange) {
	var (
		prefixes []netip.Prefix
		routes   []ipAddressRange
	)
	if m.hintIP4.IsValid() {
		prefixes = append(prefixes, m.hintIP4)
		routes = append(routes, ipAddressRange{
			Start:      netip.AddrFrom4([4]byte{0, 0, 0, 0}),
			End:        netip.AddrFrom4([4]byte{255, 255, 255, 255}),
			IPProtocol: 0,
		})
	}
	if m.hintIP6.IsValid() {
		prefixes = append(prefixes, m.hintIP6)
		routes = append(routes, ipAddressRange{
			Start:      netip.AddrFrom16([16]byte{}),
			End:        netip.AddrFrom16([16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}),
			IPProtocol: 0,
		})
	}
	return prefixes, routes
}

func (m *ConnectIPEndpoint) buildAddressRequests() []requestedAddress {
	var (
		reqs  []requestedAddress
		reqID uint64 = 1
	)
	if m.reqIPv4 {
		p := m.hintIP4
		if !p.IsValid() {
			p = netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 32)
		}
		reqs = append(reqs, requestedAddress{RequestID: reqID, Prefix: p})
		reqID++
	}
	if m.reqIPv6 {
		p := m.hintIP6
		if !p.IsValid() {
			p = netip.PrefixFrom(netip.AddrFrom16([16]byte{}), 128)
		}
		reqs = append(reqs, requestedAddress{RequestID: reqID, Prefix: p})
	}
	return reqs
}

func (m *ConnectIPEndpoint) ensureSession(ctx context.Context) (*connectIPSession, error) {
	if err := m.ctx.Err(); err != nil {
		return nil, net.ErrClosed
	}
	if sess := m.activeSession(); sess != nil {
		return sess, nil
	}

	m.dialMu.Lock()
	defer m.dialMu.Unlock()

	if err := m.ctx.Err(); err != nil {
		return nil, net.ErrClosed
	}
	if sess := m.activeSession(); sess != nil {
		return sess, nil
	}

	if prev := m.detachSession(nil); prev != nil {
		prev.close()
	}

	dialCtx, cancel := context.WithTimeout(ctx, m.handshakeTimeout())
	defer cancel()
	stopWatch := context.AfterFunc(m.ctx, cancel)
	defer stopWatch()

	sess, err := m.establishSession(dialCtx)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if m.ctx.Err() != nil {
		m.mu.Unlock()
		sess.close()
		return nil, net.ErrClosed
	}
	m.current = sess
	m.mu.Unlock()

	transportName := "h3"
	if m.http2 {
		transportName = "h2"
	}
	slog.Info("connect-ip tunnel active", "name", m.name, "transport", transportName, "uri", m.targetURL.String(), "local", sess.stack.localAddr(), "mtu", m.mtu)
	return sess, nil
}

func (m *ConnectIPEndpoint) establishSession(ctx context.Context) (*connectIPSession, error) {
	if m.http2 {
		return m.establishHTTP2Session(ctx)
	}
	return m.establishHTTP3Session(ctx)
}

func (m *ConnectIPEndpoint) serverName() string {
	if m.sni != "" {
		return m.sni
	}
	return m.host
}

func (m *ConnectIPEndpoint) establishHTTP2Session(ctx context.Context) (*connectIPSession, error) {
	minTLS := uint16(tls.VersionTLS12)
	if m.outerTCP.TLSHint&packet.TLSHintTLS13 != 0 {
		minTLS = tls.VersionTLS13
	}
	tlsCfg, err := buildTLSConfig(m.serverName(), http2.NextProtoTLS, minTLS, m.insecure, m.clientKey, m.pinnedPubKey)
	if err != nil {
		return nil, err
	}

	rawConn, err := openOuterStreamConn(ctx, m.openStreamConn, m.host, m.port, m.outerTCP)
	if err != nil {
		return nil, fmt.Errorf("open connect-ip TCP connection for %s:%d: %w", m.host, m.port, err)
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("connect-ip TLS handshake %s:%d: %w", m.host, m.port, err)
	}
	if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != http2.NextProtoTLS {
		_ = rawConn.Close()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("connect-ip server negotiated ALPN %q, want %q", proto, http2.NextProtoTLS)
	}

	h2Stream, resp, err := openH2ConnectIPStream(
		ctx,
		rawConn,
		tlsConn,
		m.targetURL,
		m.authorization,
		defaultKeepAlive,
		m.handshakeTimeout(),
	)
	if err != nil {
		return nil, err
	}

	if err := m.validateConnectIPResponse(resp); err != nil {
		h2Stream.Close()
		return nil, err
	}

	sessCtx, sessCancel := context.WithCancel(m.ctx)
	return m.startSession(ctx, sessCtx, sessCancel, h2Stream, h2Stream, nil, nil, h2Stream.Close)
}

func (m *ConnectIPEndpoint) validateConnectIPResponse(resp *http.Response) error {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("connect-ip rejected with HTTP %d", resp.StatusCode)
	}
	staticMode := m.hasStaticAddresses()
	capsuleHeaderVals := resp.Header.Values(capsuleProtocolHeader)
	if len(capsuleHeaderVals) > 0 || !staticMode {
		capsuleOK, err := quic.ParseCapsuleProtocolHeader(capsuleHeaderVals)
		if err != nil || !capsuleOK {
			if err != nil {
				return fmt.Errorf("connect-ip response: %w", err)
			}
			return errors.New("connect-ip response rejected Capsule-Protocol (?0)")
		}
	}
	return nil
}

func (m *ConnectIPEndpoint) startSession(
	ctx context.Context,
	sessCtx context.Context,
	sessCancel context.CancelFunc,
	capsuleReader io.Reader,
	capsuleWriter io.Writer,
	sendDatagram func([]byte) error,
	recvDatagram func(context.Context) ([]byte, error),
	closeTransport func(),
) (*connectIPSession, error) {
	st, err := newConnectIPStack(m.mtu)
	if err != nil {
		sessCancel()
		closeTransport()
		return nil, err
	}

	sess := &connectIPSession{
		stack:          st,
		capsuleReader:  capsuleReader,
		capsuleWriter:  capsuleWriter,
		sendDatagram:   sendDatagram,
		recvDatagram:   recvDatagram,
		closeTransport: closeTransport,
		cancel:         sessCancel,
		done:           make(chan struct{}),
		ready:          make(chan struct{}),
	}

	if m.hasStaticAddresses() {
		prefixes, routes := m.staticPrefixesAndRoutes()
		if err := st.SetAssignedPrefixes(prefixes); err != nil {
			sessCancel()
			closeTransport()
			st.Close()
			return nil, err
		}
		st.SetPeerRoutes(routes)
		sess.readyOnce.Do(func() { close(sess.ready) })
	} else if reqs := m.buildAddressRequests(); len(reqs) > 0 {
		payload, err := encodeAddressRequest(reqs)
		if err != nil {
			sessCancel()
			closeTransport()
			st.Close()
			return nil, err
		}
		stopWriteWatch := context.AfterFunc(ctx, closeTransport)
		err = sess.writeCapsule(capsuleAddressRequest, payload)
		if !stopWriteWatch() {
			sessCancel()
			closeTransport()
			st.Close()
			return nil, fmt.Errorf("send ADDRESS_REQUEST capsule: %w", ctx.Err())
		}
		if err != nil {
			sessCancel()
			closeTransport()
			st.Close()
			return nil, fmt.Errorf("send ADDRESS_REQUEST capsule: %w", err)
		}
	}

	go m.runSession(sessCtx, sess)

	select {
	case <-sess.ready:
		return sess, nil
	case <-sess.done:
		err := sess.sessionErr()
		sess.close()
		if err == nil {
			err = errors.New("connect-ip session closed before address and route assignment")
		}
		return nil, err
	case <-ctx.Done():
		sess.close()
		return nil, fmt.Errorf("connect-ip waiting for ADDRESS_ASSIGN/ROUTE_ADVERTISEMENT: %w", ctx.Err())
	}
}

func (m *ConnectIPEndpoint) runSession(ctx context.Context, sess *connectIPSession) {
	defer close(sess.done)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)
	go func() {
		errCh <- m.readCapsules(ctx, sess)
	}()
	go func() {
		if sess.sendDatagram != nil && sess.recvDatagram != nil {
			errCh <- sess.stack.runDatagrams(ctx, sess.sendDatagram, sess.recvDatagram)
			return
		}
		errCh <- sess.stack.sendLoop(ctx, func(dgram []byte) error {
			return sess.writeCapsule(capsuleDatagram, dgram)
		})
	}()

	select {
	case err := <-errCh:
		sess.setErr(err)
		cancel()
		sess.closeTransport()
		<-errCh
	case <-ctx.Done():
		sess.closeTransport()
		<-errCh
		<-errCh
	}
}

func (m *ConnectIPEndpoint) readCapsules(ctx context.Context, sess *connectIPSession) error {
	parser := quic.NewCapsuleParser(sess.capsuleReader)
	dgramBuf := make([]byte, maxDatagramCapsuleSize+1)
	checkReady := func() {
		if sess.stack.hasAssignedAddress() && sess.stack.hasPeerRoutes() {
			sess.readyOnce.Do(func() { close(sess.ready) })
		}
	}
	for {
		ct, cr, err := parser.Next()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read connect-ip capsule: %w", err)
		}

		switch ct {
		case capsuleDatagram:
			if cr.N > maxDatagramCapsuleSize {
				if cr.N > maxDiscardCapsuleSize {
					return fmt.Errorf("DATAGRAM capsule too large to discard: %d bytes", cr.N)
				}
				if _, err := io.Copy(io.Discard, cr); err != nil {
					if ctx.Err() != nil {
						return nil
					}
					return fmt.Errorf("discard oversized DATAGRAM capsule: %w", err)
				}
				continue
			}
			want := int(cr.N)
			n, err := io.ReadFull(cr, dgramBuf[:want])
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("read connect-ip DATAGRAM capsule: %w", err)
			}
			sess.stack.handleInboundDatagram(dgramBuf[:n])

		case capsuleAddressAssign:
			if cr.N > maxControlCapsuleSize {
				return fmt.Errorf("ADDRESS_ASSIGN capsule too large: %d bytes", cr.N)
			}
			assigned, err := decodeAddressAssign(cr)
			if err != nil {
				return err
			}
			prefixes := make([]netip.Prefix, 0, len(assigned))
			for _, a := range assigned {
				prefixes = append(prefixes, a.Prefix)
			}
			if err := sess.stack.SetAssignedPrefixes(prefixes); err != nil {
				return err
			}

			// RFC 9484 Section 4.7.3: advertise our assigned prefixes back to the proxy.
			ranges := make([]ipAddressRange, 0, len(prefixes))
			for _, p := range prefixes {
				ranges = append(ranges, prefixToRange(p, 0))
			}
			routePayload, err := encodeRouteAdvertisement(ranges)
			if err != nil {
				return err
			}
			if err := sess.writeCapsule(capsuleRouteAdvertisement, routePayload); err != nil {
				return fmt.Errorf("send ROUTE_ADVERTISEMENT capsule: %w", err)
			}
			checkReady()

		case capsuleRouteAdvertisement:
			if cr.N > maxControlCapsuleSize {
				return fmt.Errorf("ROUTE_ADVERTISEMENT capsule too large: %d bytes", cr.N)
			}
			routes, err := decodeRouteAdvertisement(cr)
			if err != nil {
				return err
			}
			sess.stack.SetPeerRoutes(routes)
			checkReady()

		case capsuleAddressRequest:
			if cr.N > maxControlCapsuleSize {
				return fmt.Errorf("ADDRESS_REQUEST capsule too large: %d bytes", cr.N)
			}
			if _, err := decodeAddressRequest(cr); err != nil {
				return err
			}

		default:
			// RFC 9297 Section 3.2: endpoints MUST ignore unknown capsule types.
			if cr.N > maxDiscardCapsuleSize {
				return fmt.Errorf("unknown capsule %d too large to discard: %d bytes", ct, cr.N)
			}
			if _, err := io.Copy(io.Discard, cr); err != nil {
				return fmt.Errorf("discard unknown capsule %d: %w", ct, err)
			}
		}
	}
}

func (m *ConnectIPEndpoint) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	sess, err := m.ensureSession(ctx)
	if err != nil {
		return nil, err
	}
	return sess.stack.DialTCP(ctx, addr)
}

func (m *ConnectIPEndpoint) DialTCPWithSender(ctx context.Context, addr netip.AddrPort, _ packet.DialConfig) (net.Conn, packet.PacketSender, error) {
	conn, err := m.DialTCP(ctx, addr)
	return conn, nil, err
}

func (m *ConnectIPEndpoint) DialTCPFastOpen(context.Context, netip.AddrPort, packet.DialConfig, []byte) (net.Conn, int, packet.PacketSender, error) {
	return nil, 0, nil, packet.ErrFastOpenFailed
}

func (m *ConnectIPEndpoint) DialUDP(addr netip.AddrPort) (net.Conn, error) {
	sess, err := m.ensureSession(m.ctx)
	if err != nil {
		return nil, err
	}
	return sess.stack.DialUDP(addr)
}

func (m *ConnectIPEndpoint) LocalAddr() netip.Addr {
	if sess := m.activeSession(); sess != nil {
		return sess.stack.localAddr()
	}
	return netip.Addr{}
}

func (m *ConnectIPEndpoint) Close() error {
	m.stopOnce.Do(func() {
		m.cancel()
		m.dialMu.Lock()
		prev := m.detachSession(nil)
		m.dialMu.Unlock()
		if prev != nil {
			prev.close()
		}
	})
	return nil
}

func (m *ConnectIPEndpoint) String() string {
	return net.JoinHostPort(m.host, strconv.Itoa(m.port))
}
