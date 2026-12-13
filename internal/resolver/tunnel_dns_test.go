package resolver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/packet"
	xquic "golang.org/x/net/quic"
)

type memDatagram struct {
	data []byte
	from net.Addr
}

type memPacketHub struct {
	addr   *net.UDPAddr
	inCh   chan memDatagram
	mu     sync.Mutex
	peers  map[string]chan []byte
	closed bool
}

func newMemPacketHub(addr *net.UDPAddr) *memPacketHub {
	return &memPacketHub{
		addr:  addr,
		inCh:  make(chan memDatagram, 128),
		peers: make(map[string]chan []byte),
	}
}

func (h *memPacketHub) newClientConn(clientAddr *net.UDPAddr) net.Conn {
	ch := make(chan []byte, 128)
	h.mu.Lock()
	h.peers[clientAddr.String()] = ch
	h.mu.Unlock()
	return &memUDPClientConn{hub: h, local: clientAddr, remote: h.addr, rx: ch}
}

func (h *memPacketHub) ReadFrom(p []byte) (int, net.Addr, error) {
	pkt, ok := <-h.inCh
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(p, pkt.data), pkt.from, nil
}

func (h *memPacketHub) WriteTo(p []byte, addr net.Addr) (int, error) {
	h.mu.Lock()
	ch := h.peers[addr.String()]
	closed := h.closed
	h.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if ch != nil {
		select {
		case ch <- bytes.Clone(p):
		default:
		}
	}
	return len(p), nil
}

func (h *memPacketHub) Close() error {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		close(h.inCh)
		for _, ch := range h.peers {
			close(ch)
		}
		h.peers = nil
	}
	h.mu.Unlock()
	return nil
}

func (h *memPacketHub) LocalAddr() net.Addr              { return h.addr }
func (h *memPacketHub) SetDeadline(time.Time) error      { return nil }
func (h *memPacketHub) SetReadDeadline(time.Time) error  { return nil }
func (h *memPacketHub) SetWriteDeadline(time.Time) error { return nil }

type memUDPClientConn struct {
	hub    *memPacketHub
	local  *net.UDPAddr
	remote *net.UDPAddr
	rx     chan []byte
	once   sync.Once
	closed atomic.Bool
}

func (c *memUDPClientConn) Read(b []byte) (int, error) {
	pkt, ok := <-c.rx
	if !ok {
		return 0, net.ErrClosed
	}
	return copy(b, pkt), nil
}

func (c *memUDPClientConn) Write(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.hub.mu.Lock()
	closed := c.hub.closed
	if !closed {
		c.hub.inCh <- memDatagram{data: bytes.Clone(b), from: c.local}
	}
	c.hub.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	return len(b), nil
}

func (c *memUDPClientConn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		c.hub.mu.Lock()
		if !c.hub.closed {
			if ch, ok := c.hub.peers[c.local.String()]; ok {
				delete(c.hub.peers, c.local.String())
				close(ch)
			}
		}
		c.hub.mu.Unlock()
	})
	return nil
}

func (c *memUDPClientConn) LocalAddr() net.Addr              { return c.local }
func (c *memUDPClientConn) RemoteAddr() net.Addr             { return c.remote }
func (c *memUDPClientConn) SetDeadline(time.Time) error      { return nil }
func (c *memUDPClientConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memUDPClientConn) SetWriteDeadline(time.Time) error { return nil }

type memStreamEnd struct {
	mu     *sync.Mutex
	cond   *sync.Cond
	rBuf   *bytes.Buffer
	wBuf   *bytes.Buffer
	closed *bool
	local  net.Addr
	remote net.Addr
}

func newMemStreamPair(local, remote net.Addr) (net.Conn, net.Conn) {
	mu := &sync.Mutex{}
	cond := sync.NewCond(mu)
	aToB := &bytes.Buffer{}
	bToA := &bytes.Buffer{}
	closed := false
	return &memStreamEnd{mu: mu, cond: cond, rBuf: bToA, wBuf: aToB, closed: &closed, local: local, remote: remote},
		&memStreamEnd{mu: mu, cond: cond, rBuf: aToB, wBuf: bToA, closed: &closed, local: remote, remote: local}
}

func (s *memStreamEnd) Read(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.rBuf.Len() == 0 && !*s.closed {
		s.cond.Wait()
	}
	if s.rBuf.Len() == 0 {
		return 0, io.EOF
	}
	return s.rBuf.Read(b)
}

func (s *memStreamEnd) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if *s.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := s.wBuf.Write(b)
	s.cond.Broadcast()
	return n, err
}

func (s *memStreamEnd) Close() error {
	s.mu.Lock()
	*s.closed = true
	s.cond.Broadcast()
	s.mu.Unlock()
	return nil
}

func (s *memStreamEnd) LocalAddr() net.Addr              { return s.local }
func (s *memStreamEnd) RemoteAddr() net.Addr             { return s.remote }
func (s *memStreamEnd) SetDeadline(time.Time) error      { return nil }
func (s *memStreamEnd) SetReadDeadline(time.Time) error  { return nil }
func (s *memStreamEnd) SetWriteDeadline(time.Time) error { return nil }

type memListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed atomic.Bool
	once   sync.Once
}

func newMemListener(addr net.Addr) *memListener {
	return &memListener{addr: addr, ch: make(chan net.Conn, 16)}
}

func (l *memListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *memListener) Close() error {
	l.once.Do(func() {
		l.closed.Store(true)
		close(l.ch)
	})
	return nil
}

func (l *memListener) Addr() net.Addr { return l.addr }

func (l *memListener) dial(clientAddr net.Addr) (net.Conn, error) {
	if l.closed.Load() {
		return nil, net.ErrClosed
	}
	c, s := newMemStreamPair(clientAddr, l.addr)
	l.ch <- s
	return c, nil
}

type mockDNS6in4Tunnel struct {
	localIP netip.Addr
	portSeq atomic.Uint32

	tcpHandlers map[uint16]func(net.Conn)
	tfoCalls    atomic.Int32
	tcpCalls    atomic.Int32
	udpCalls    atomic.Int32

	dohListener *memListener
	udpHubs     map[uint16]*memPacketHub
}

func (m *mockDNS6in4Tunnel) nextClientPort() int {
	return 40000 + int(m.portSeq.Add(1))
}

func (m *mockDNS6in4Tunnel) DialTCP(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
	m.tcpCalls.Add(1)
	clientAddr := &net.TCPAddr{IP: m.localIP.AsSlice(), Port: m.nextClientPort()}
	if addr.Port() == 443 && m.dohListener != nil {
		return m.dohListener.dial(clientAddr)
	}
	h, ok := m.tcpHandlers[addr.Port()]
	if !ok {
		return nil, errors.New("unexpected TCP port")
	}
	remoteAddr := &net.TCPAddr{IP: addr.Addr().AsSlice(), Port: int(addr.Port())}
	c, s := newMemStreamPair(clientAddr, remoteAddr)
	go h(s)
	return c, nil
}

func (m *mockDNS6in4Tunnel) DialTCPWithSender(ctx context.Context, addr netip.AddrPort, _ packet.DialConfig) (net.Conn, packet.PacketSender, error) {
	conn, err := m.DialTCP(ctx, addr)
	return conn, nil, err
}

func (m *mockDNS6in4Tunnel) DialTCPFastOpen(ctx context.Context, addr netip.AddrPort, _ packet.DialConfig, payload []byte) (net.Conn, int, packet.PacketSender, error) {
	m.tfoCalls.Add(1)
	conn, err := m.DialTCP(ctx, addr)
	if err != nil {
		return nil, 0, nil, err
	}
	n, err := conn.Write(payload)
	if err != nil {
		conn.Close()
		return nil, 0, nil, err
	}
	return conn, n, nil, nil
}

func (m *mockDNS6in4Tunnel) DialUDP(addr netip.AddrPort) (net.Conn, error) {
	m.udpCalls.Add(1)
	hub, ok := m.udpHubs[addr.Port()]
	if !ok {
		return nil, errors.New("unexpected UDP port")
	}
	clientAddr := &net.UDPAddr{IP: m.localIP.AsSlice(), Port: m.nextClientPort()}
	return hub.newClientConn(clientAddr), nil
}

func (m *mockDNS6in4Tunnel) LocalAddr() netip.Addr { return m.localIP }
func (m *mockDNS6in4Tunnel) Close() error          { return nil }

func newTestTunnelCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serveFramedDNSConn(conn net.Conn) {
	defer conn.Close()
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	req := make([]byte, n)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	resp := dns.BuildServfail(req)
	frame := make([]byte, len(resp)+2)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
	copy(frame[2:], resp)
	_, _ = conn.Write(frame)
}

func TestAllDNSProtocolsOver6in4Tunnel(t *testing.T) {
	cert := newTestTunnelCert(t, "dns6.example.com")
	serverIP := netip.MustParseAddr("2001:db8::53")
	localIP := netip.MustParseAddr("2001:db8::2")

	// 1. UDP DNS handler on :53
	udp53Hub := newMemPacketHub(&net.UDPAddr{IP: serverIP.AsSlice(), Port: 53})
	t.Cleanup(func() { udp53Hub.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udp53Hub.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udp53Hub.WriteTo(dns.BuildServfail(buf[:n]), from)
		}
	}()

	// 2. DoQ handler on :853
	doqHub := newMemPacketHub(&net.UDPAddr{IP: serverIP.AsSlice(), Port: 853})
	t.Cleanup(func() { doqHub.Close() })
	doqEp, err := xquic.NewEndpoint(doqHub, &xquic.Config{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"doq"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := doqEp.Accept(context.Background())
			if err != nil {
				return
			}
			wg.Go(func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					var lenBuf [2]byte
					if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
						stream.CloseRead()
						_ = stream.CloseWrite()
						return
					}
					n := int(binary.BigEndian.Uint16(lenBuf[:]))
					req := make([]byte, n)
					if _, err := io.ReadFull(stream, req); err != nil {
						stream.CloseRead()
						_ = stream.CloseWrite()
						return
					}
					resp := dns.BuildServfail(req)
					frame := make([]byte, len(resp)+2)
					binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
					copy(frame[2:], resp)
					_, _ = stream.Write(frame)
					_ = stream.CloseWrite()
					stream.CloseRead()
				}
			})
		}
	})
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = doqEp.Close(ctx)
		wg.Wait()
	})

	// 3. DoH HTTPS server on :443 over memListener
	dohLn := newMemListener(&net.TCPAddr{IP: serverIP.AsSlice(), Port: 443})
	dohSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(dns.BuildServfail(body))
		}),
	}
	tlsDohLn := tls.NewListener(dohLn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	go func() { _ = dohSrv.Serve(tlsDohLn) }()
	t.Cleanup(func() {
		_ = dohSrv.Close()
		_ = dohLn.Close()
	})

	// 4. Mock 6in4 tunnel endpoint serving TCP(:53), DoT(:853), DoH(:443), UDP(:53), DoQ(:853).
	mockTun := &mockDNS6in4Tunnel{
		localIP:     localIP,
		dohListener: dohLn,
		tcpHandlers: map[uint16]func(net.Conn){
			53: serveFramedDNSConn,
			853: func(raw net.Conn) {
				serveFramedDNSConn(tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}}))
			},
		},
		udpHubs: map[uint16]*memPacketHub{
			53:  udp53Hub,
			853: doqHub,
		},
	}

	loadTestProfile(t, []config.OutboundConfig{
		{Name: "default", DNS: "udp://127.0.0.1:53"},
		{Name: "he-6in4", Protocol: "6in4", Hint: "quic-frag"},
	}, `
[he-6in4]
2001:db8::/32
`)
	ob := config.GetOutboundByName("he-6in4")
	ob.Tunnel = mockTun

	for _, tc := range []struct {
		name string
		addr string
		id   uint16
	}{
		{"udp", "udp://[2001:db8::53]:53", 0x1101},
		{"tcp", "tcp://[2001:db8::53]:53", 0x1102},
		{"tfo", "tfo://[2001:db8::53]:53", 0x1103},
		{"dot", "tls://[2001:db8::53]:853?domain=dns6.example.com&hint=insecure", 0x1104},
		{"doh", "https://[2001:db8::53]/dns-query?domain=dns6.example.com&hint=insecure", 0x1105},
		{"doq", "quic://[2001:db8::53]:853?domain=dns6.example.com&hint=insecure", 0x1106},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up, err := dns.NewUpstream("tun-"+tc.name, "", tc.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer up.Close()

			req := dns.PackRequest("www.example.com", 1, tc.id, "", 0)
			resp, err := up.Lookup(req, dnsDialers)
			if err != nil {
				t.Fatalf("%s over 6in4 tunnel failed: %v", tc.name, err)
			}
			if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != tc.id {
				t.Fatalf("%s unexpected DNS response: %x", tc.name, resp)
			}
		})
	}

	if mockTun.udpCalls.Load() < 2 {
		t.Fatalf("expected >=2 tunnel DialUDP calls (udp + doq), got %d", mockTun.udpCalls.Load())
	}
	if mockTun.tcpCalls.Load() < 4 {
		t.Fatalf("expected >=4 tunnel DialTCP calls (tcp + tfo + dot + doh), got %d", mockTun.tcpCalls.Load())
	}
	if mockTun.tfoCalls.Load() != 1 {
		t.Fatalf("expected 1 tunnel DialTCPFastOpen call, got %d", mockTun.tfoCalls.Load())
	}
}

func countTLSHandshakeRecords(b []byte) int {
	count := 0
	for len(b) >= 5 && b[0] == 0x16 {
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if 5+n > len(b) {
			break
		}
		count++
		b = b[5+n:]
	}
	return count
}

func TestDoTAndDoHStreamDesyncOver6in4Tunnel(t *testing.T) {
	cert := newTestTunnelCert(t, "dns6.example.com")
	serverIP := netip.MustParseAddr("2001:db8::53")
	localIP := netip.MustParseAddr("2001:db8::2")

	dohLn := newMemListener(&net.TCPAddr{IP: serverIP.AsSlice(), Port: 443})
	dohSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(dns.BuildServfail(body))
		}),
	}
	tlsDohLn := tls.NewListener(dohLn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	go func() { _ = dohSrv.Serve(tlsDohLn) }()
	t.Cleanup(func() {
		_ = dohSrv.Close()
		_ = dohLn.Close()
	})

	mockTun := &mockDNS6in4Tunnel{
		localIP:     localIP,
		dohListener: dohLn,
		tcpHandlers: map[uint16]func(net.Conn){
			853: func(raw net.Conn) {
				serveFramedDNSConn(tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}}))
			},
		},
	}

	loadTestProfile(t, []config.OutboundConfig{
		{Name: "default", DNS: "udp://127.0.0.1:53"},
		{Name: "he-6in4", Protocol: "6in4", Hint: "tls-frag,tcp-frag"},
	}, `
[he-6in4]
2001:db8::/32
`)
	ob := config.GetOutboundByName("he-6in4")
	ob.Tunnel = mockTun

	prevTCPDialer := TCPDialer
	t.Cleanup(func() { TCPDialer = prevTCPDialer })

	var (
		mu          sync.Mutex
		dialRecords []int
		sniLengths  []int
	)
	TCPDialer = func(outbound *config.Outbound, host string, port int, payload []byte, offset, length int) (net.Conn, error) {
		mu.Lock()
		dialRecords = append(dialRecords, countTLSHandshakeRecords(payload))
		sniLengths = append(sniLengths, length)
		mu.Unlock()

		ap := netip.AddrPortFrom(netip.MustParseAddr(host), uint16(port))
		conn, err := outbound.Tunnel.DialTCP(context.Background(), ap)
		if err != nil {
			return nil, err
		}
		if len(payload) > 0 {
			if _, err := conn.Write(payload); err != nil {
				conn.Close()
				return nil, err
			}
		}
		return conn, nil
	}

	for _, tc := range []struct {
		name string
		addr string
		id   uint16
	}{
		{"dot", "tls://[2001:db8::53]:853?domain=dns6.example.com&hint=insecure", 0x2201},
		{"doh", "https://[2001:db8::53]/dns-query?domain=dns6.example.com&hint=insecure", 0x2202},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up, err := dns.NewUpstream("desync-"+tc.name, "", tc.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer up.Close()

			req := dns.PackRequest("www.example.com", 1, tc.id, "", 0)
			resp, err := up.Lookup(req, dnsDialers)
			if err != nil {
				t.Fatalf("%s with TLS/TCP desync over 6in4 failed: %v", tc.name, err)
			}
			if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != tc.id {
				t.Fatalf("%s unexpected DNS response: %x", tc.name, resp)
			}
		})
	}

	if len(dialRecords) != 2 {
		t.Fatalf("expected 2 desync TCPDialer calls (DoT + DoH), got %d", len(dialRecords))
	}
	for i, recs := range dialRecords {
		if recs < 2 {
			t.Fatalf("call %d expected tls-frag to produce >=2 TLS records, got %d", i, recs)
		}
		if sniLengths[i] != len("dns6.example.com") {
			t.Fatalf("call %d expected SNI length %d, got %d", i, len("dns6.example.com"), sniLengths[i])
		}
	}

	// Closing deferredDesyncConn before Write must unblock concurrent Read cleanly.
	dc := newDeferredDesyncConn(ob, "2001:db8::53", 853)
	readErrCh := make(chan error, 1)
	go func() {
		var buf [8]byte
		_, err := dc.Read(buf[:])
		readErrCh <- err
	}()
	_ = dc.Close()
	if err := <-readErrCh; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on Read after early Close, got %v", err)
	}
}
