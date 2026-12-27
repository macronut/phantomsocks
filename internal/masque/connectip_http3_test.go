//go:build masque && quicgo

package masque

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/macronut/phantomsocks/internal/quic"
	"github.com/macronut/phantomsocks/internal/tunnel"
)

type memPacket struct {
	data []byte
	from net.Addr
}

type memUDPHub struct {
	serverAddr *net.UDPAddr
	serverCh   chan memPacket

	mu         sync.Mutex
	clients    map[string]chan memPacket
	nextPort   int
	closed     bool
	closeCh    chan struct{}
	initialCnt *atomic.Int32
}

func newMemUDPHub(serverAddr *net.UDPAddr, initialCnt *atomic.Int32) *memUDPHub {
	return &memUDPHub{
		serverAddr: serverAddr,
		serverCh:   make(chan memPacket, 512),
		clients:    make(map[string]chan memPacket),
		nextPort:   41000,
		closeCh:    make(chan struct{}),
		initialCnt: initialCnt,
	}
}

func (h *memUDPHub) openClient() *memUDPClient {
	h.mu.Lock()
	port := h.nextPort
	h.nextPort++
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	ch := make(chan memPacket, 512)
	h.clients[addr.String()] = ch
	h.mu.Unlock()
	return &memUDPClient{hub: h, local: addr, rx: ch, closeCh: make(chan struct{})}
}

func (h *memUDPHub) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-h.closeCh:
		return 0, nil, net.ErrClosed
	case pkt := <-h.serverCh:
		return copy(p, pkt.data), pkt.from, nil
	}
}

func (h *memUDPHub) WriteTo(p []byte, addr net.Addr) (int, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return 0, net.ErrClosed
	}
	ch := h.clients[addr.String()]
	h.mu.Unlock()
	if ch == nil {
		return len(p), nil
	}
	select {
	case ch <- memPacket{data: bytes.Clone(p), from: h.serverAddr}:
	default:
	}
	return len(p), nil
}

func (h *memUDPHub) Close() error {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		close(h.closeCh)
	}
	h.mu.Unlock()
	return nil
}

func (h *memUDPHub) LocalAddr() net.Addr              { return h.serverAddr }
func (h *memUDPHub) SetDeadline(time.Time) error      { return nil }
func (h *memUDPHub) SetReadDeadline(time.Time) error  { return nil }
func (h *memUDPHub) SetWriteDeadline(time.Time) error { return nil }

type memUDPClient struct {
	hub     *memUDPHub
	local   *net.UDPAddr
	rx      chan memPacket
	once    sync.Once
	closeCh chan struct{}
}

func (c *memUDPClient) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closeCh:
		return 0, nil, net.ErrClosed
	case <-c.hub.closeCh:
		return 0, nil, net.ErrClosed
	case pkt := <-c.rx:
		return copy(p, pkt.data), pkt.from, nil
	}
}

func (c *memUDPClient) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.hub.closeCh:
		return 0, net.ErrClosed
	default:
	}
	if c.hub.initialCnt != nil && quic.IsInitialDatagram(p) {
		c.hub.initialCnt.Add(1)
	}
	select {
	case c.hub.serverCh <- memPacket{data: bytes.Clone(p), from: c.local}:
	default:
	}
	return len(p), nil
}

func (c *memUDPClient) Close() error {
	c.once.Do(func() {
		close(c.closeCh)
		c.hub.mu.Lock()
		delete(c.hub.clients, c.local.String())
		c.hub.mu.Unlock()
	})
	return nil
}

func (c *memUDPClient) LocalAddr() net.Addr              { return c.local }
func (c *memUDPClient) SetDeadline(time.Time) error      { return nil }
func (c *memUDPClient) SetReadDeadline(time.Time) error  { return nil }
func (c *memUDPClient) SetWriteDeadline(time.Time) error { return nil }

type testConnectIPServer struct {
	hub            *memUDPHub
	srv            *http3.Server
	peerStack      *stack.Stack
	peerEP         *channel.Endpoint
	peerIP4        netip.Addr
	peerIP6        netip.Addr
	assign4        netip.Prefix
	assign6        netip.Prefix
	advertise      []ipAddressRange
	wantAuth       string
	sendUnknownCap bool
	sendBadCtxDG   bool

	mu              sync.Mutex
	gotReqPaths     []string
	gotClientReqs   []requestedAddress
	gotClientRoutes []ipAddressRange
	activeStreams   []*http3.Stream
	connectCount    atomic.Int32
}

func startTestConnectIPServer(t *testing.T, opts func(*testConnectIPServer)) *testConnectIPServer {
	t.Helper()

	ts := &testConnectIPServer{
		peerIP4: netip.MustParseAddr("198.51.100.10"),
		peerIP6: netip.MustParseAddr("2001:db8:2::10"),
		assign4: netip.MustParsePrefix("10.200.0.2/32"),
		assign6: netip.MustParsePrefix("2001:db8:1::2/128"),
		advertise: []ipAddressRange{
			{Start: netip.MustParseAddr("198.51.100.0"), End: netip.MustParseAddr("198.51.100.255"), IPProtocol: 0},
			{Start: netip.MustParseAddr("2001:db8:2::"), End: netip.MustParseAddr("2001:db8:2::ffff"), IPProtocol: 0},
		},
	}
	if opts != nil {
		opts(ts)
	}

	ts.peerStack, ts.peerEP = newPeerEchoStack(t, ts.peerIP4, ts.peerIP6)

	if ts.hub == nil {
		ts.hub = newMemUDPHub(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, nil)
	}
	cert := newTestCert(t, "masque.example.com")
	ts.srv = &http3.Server{
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{cert}},
		EnableDatagrams: true,
		Handler:         http.HandlerFunc(ts.handleConnectIP),
	}
	go func() { _ = ts.srv.Serve(ts.hub) }()
	t.Cleanup(func() {
		_ = ts.srv.Close()
		_ = ts.hub.Close()
		ts.peerStack.Close()
		ts.peerEP.Close()
		ts.peerStack.Wait()
	})
	return ts
}

func (ts *testConnectIPServer) handleConnectIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.Proto != connectIPProtocol {
		http.Error(w, "expected CONNECT-IP", http.StatusBadRequest)
		return
	}
	if ts.wantAuth != "" && r.Header.Get("Proxy-Authorization") != ts.wantAuth {
		http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
		return
	}
	if ok, err := quic.ParseCapsuleProtocolHeader(r.Header.Values(http3.CapsuleProtocolHeader)); err != nil || !ok {
		http.Error(w, "missing Capsule-Protocol", http.StatusBadRequest)
		return
	}

	ts.mu.Lock()
	ts.gotReqPaths = append(ts.gotReqPaths, r.URL.Path)
	ts.mu.Unlock()
	ts.connectCount.Add(1)

	w.Header().Set(http3.CapsuleProtocolHeader, "?1")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()

	str := w.(http3.HTTPStreamer).HTTPStream()
	ts.mu.Lock()
	ts.activeStreams = append(ts.activeStreams, str)
	ts.mu.Unlock()
	defer str.Close()

	var writeMu sync.Mutex
	writeCap := func(ct http3.CapsuleType, val []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return http3.WriteCapsule(quicvarint.NewWriter(str), ct, val)
	}

	if ts.sendUnknownCap {
		_ = writeCap(0x99, []byte("ignore-me"))
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	go func() {
		if ts.sendBadCtxDG {
			bad := append(quicvarint.Append(nil, 7), []byte("non-zero-context")...)
			_ = str.SendDatagram(bad)
		}
		var frame []byte
		for ctx.Err() == nil {
			pkt := ts.peerEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			frame = quicvarint.Append(frame[:0], ipDatagramContextID)
			frame = append(frame, view.AsSlice()...)
			err := str.SendDatagram(frame)
			view.Release()
			pkt.DecRef()
			if err != nil {
				return
			}
		}
	}()

	go func() {
		for {
			dg, err := str.ReceiveDatagram(ctx)
			if err != nil {
				cancel()
				return
			}
			cid, n, err := quicvarint.Parse(dg)
			if err != nil || cid != ipDatagramContextID {
				continue
			}
			raw := dg[n:]
			if len(raw) < header.IPv4MinimumSize {
				continue
			}
			var proto tcpip.NetworkProtocolNumber
			switch raw[0] >> 4 {
			case 4:
				proto = ipv4.ProtocolNumber
			case 6:
				proto = ipv6.ProtocolNumber
			default:
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(raw),
			})
			ts.peerEP.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	}()

	parser := http3.NewCapsuleParser(str)
	for {
		ct, cr, err := parser.Next()
		if err != nil {
			return
		}
		switch capsuleType(ct) {
		case capsuleAddressRequest:
			reqs, err := decodeAddressRequest(cr)
			if err != nil {
				return
			}
			ts.mu.Lock()
			ts.gotClientReqs = append(ts.gotClientReqs, reqs...)
			ts.mu.Unlock()

			var assigns []assignedAddress
			for _, req := range reqs {
				if req.Prefix.Addr().Is4() && ts.assign4.IsValid() {
					assigns = append(assigns, assignedAddress{RequestID: req.RequestID, Prefix: ts.assign4})
				} else if req.Prefix.Addr().Is6() && ts.assign6.IsValid() {
					assigns = append(assigns, assignedAddress{RequestID: req.RequestID, Prefix: ts.assign6})
				}
			}
			if payload, err := encodeAddressAssign(assigns); err == nil {
				_ = writeCap(http3.CapsuleType(capsuleAddressAssign), payload)
			}
			if payload, err := encodeRouteAdvertisement(ts.advertise); err == nil {
				_ = writeCap(http3.CapsuleType(capsuleRouteAdvertisement), payload)
			}
		case capsuleRouteAdvertisement:
			routes, err := decodeRouteAdvertisement(cr)
			if err != nil {
				return
			}
			ts.mu.Lock()
			ts.gotClientRoutes = append(ts.gotClientRoutes, routes...)
			ts.mu.Unlock()
		default:
			_, _ = io.Copy(io.Discard, cr)
		}
	}
}

func (ts *testConnectIPServer) openPacketConn(_ context.Context, _ string, _ int, _ string, quicOpts quic.WriteOptions, quicFrag bool) (net.PacketConn, *net.UDPAddr, error) {
	var pc net.PacketConn = ts.hub.openClient()
	if quicFrag || quicOpts != (quic.WriteOptions{}) {
		pc = quic.WrapPacketConn(pc, quicOpts, quicFrag)
	}
	return pc, ts.hub.serverAddr, nil
}

func TestConnectIPEndToEndDualStackTCPAndUDP(t *testing.T) {
	ts := startTestConnectIPServer(t, func(s *testConnectIPServer) {
		s.wantAuth = "Basic dXNlcjpwYXNz"
		s.sendUnknownCap = true
		s.sendBadCtxDG = true
		s.advertise = []ipAddressRange{
			{Start: netip.MustParseAddr("198.51.100.0"), End: netip.MustParseAddr("198.51.100.255"), IPProtocol: 0},
			{Start: netip.MustParseAddr("2001:db8:2::"), End: netip.MustParseAddr("2001:db8:2::ffff"), IPProtocol: 0},
			{Start: netip.MustParseAddr("192.0.2.1"), End: netip.MustParseAddr("192.0.2.1"), IPProtocol: uint8(header.TCPProtocolNumber)},
		}
	})

	ep, err := NewConnectIP(ConnectIPConfig{
		Name:           "test-connect-ip",
		Address:        "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/",
		Authorization:  "Basic dXNlcjpwYXNz",
		Insecure:       true,
		IPv4:           true,
		IPv6:           true,
		OpenPacketConn: ts.openPacketConn,
	})
	if err != nil {
		t.Fatalf("NewConnectIP: %v", err)
	}
	defer ep.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// IPv4 TCP echo
	conn4, err := ep.DialTCP(ctx, netip.AddrPortFrom(ts.peerIP4, 8080))
	if err != nil {
		t.Fatalf("DialTCP IPv4 failed: %v", err)
	}
	msg4 := []byte("hello connect-ip ipv4 tcp")
	if _, err := conn4.Write(msg4); err != nil {
		t.Fatalf("Write IPv4 TCP: %v", err)
	}
	got4 := make([]byte, len(msg4))
	if _, err := io.ReadFull(conn4, got4); err != nil {
		t.Fatalf("ReadFull IPv4 TCP: %v", err)
	}
	if !bytes.Equal(got4, msg4) {
		t.Fatalf("IPv4 TCP echo = %q, want %q", got4, msg4)
	}
	_ = conn4.Close()

	// IPv6 TCP echo
	conn6, err := ep.DialTCP(ctx, netip.AddrPortFrom(ts.peerIP6, 8080))
	if err != nil {
		t.Fatalf("DialTCP IPv6 failed: %v", err)
	}
	msg6 := []byte("hello connect-ip ipv6 tcp")
	if _, err := conn6.Write(msg6); err != nil {
		t.Fatalf("Write IPv6 TCP: %v", err)
	}
	got6 := make([]byte, len(msg6))
	if _, err := io.ReadFull(conn6, got6); err != nil {
		t.Fatalf("ReadFull IPv6 TCP: %v", err)
	}
	if !bytes.Equal(got6, msg6) {
		t.Fatalf("IPv6 TCP echo = %q, want %q", got6, msg6)
	}
	_ = conn6.Close()

	// IPv4 UDP echo
	u4, err := ep.DialUDP(netip.AddrPortFrom(ts.peerIP4, 9090))
	if err != nil {
		t.Fatalf("DialUDP IPv4 failed: %v", err)
	}
	_ = u4.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := u4.Write([]byte("udp4-ping")); err != nil {
		t.Fatalf("Write UDP4: %v", err)
	}
	ubuf := make([]byte, 64)
	n, err := u4.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "udp4-ping" {
		t.Fatalf("UDP4 echo = (%q, %v), want udp4-ping", ubuf[:n], err)
	}
	_ = u4.Close()

	// IPv6 UDP echo
	u6, err := ep.DialUDP(netip.AddrPortFrom(ts.peerIP6, 9090))
	if err != nil {
		t.Fatalf("DialUDP IPv6 failed: %v", err)
	}
	_ = u6.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := u6.Write([]byte("udp6-ping")); err != nil {
		t.Fatalf("Write UDP6: %v", err)
	}
	n, err = u6.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "udp6-ping" {
		t.Fatalf("UDP6 echo = (%q, %v), want udp6-ping", ubuf[:n], err)
	}
	_ = u6.Close()

	if _, err := ep.DialTCP(ctx, netip.MustParseAddrPort("203.0.113.1:80")); err == nil {
		t.Fatal("expected DialTCP to unadvertised IP to fail")
	}
	if _, err := ep.DialUDP(netip.MustParseAddrPort("192.0.2.1:53")); err == nil {
		t.Fatal("expected DialUDP to TCP-only advertised range to fail")
	}

	ts.mu.Lock()
	paths := append([]string(nil), ts.gotReqPaths...)
	clientRoutes := append([]ipAddressRange(nil), ts.gotClientRoutes...)
	ts.mu.Unlock()
	if len(paths) != 1 || paths[0] != "/.well-known/masque/ip/*/*/" {
		t.Fatalf("unexpected CONNECT-IP paths: %v", paths)
	}
	if len(clientRoutes) < 2 {
		t.Fatalf("expected client ROUTE_ADVERTISEMENT for assigned v4/v6 prefixes, got %+v", clientRoutes)
	}
}

func TestConnectIPOuterQUICInitialFragmentation(t *testing.T) {
	var initialCount atomic.Int32
	hub := newMemUDPHub(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, &initialCount)
	ts := startTestConnectIPServer(t, func(s *testConnectIPServer) {
		s.hub = hub
	})

	ep, err := NewConnectIP(ConnectIPConfig{
		Name:           "connect-ip-frag",
		Address:        "masque.example.com:443",
		Insecure:       true,
		IPv4:           true,
		QUICFragment:   true,
		OpenPacketConn: ts.openPacketConn,
	})
	if err != nil {
		t.Fatalf("NewConnectIP: %v", err)
	}
	defer ep.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := ep.DialTCP(ctx, netip.AddrPortFrom(ts.peerIP4, 8080))
	if err != nil {
		t.Fatalf("DialTCP with quic-frag failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("frag-ok")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 7)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "frag-ok" {
		t.Fatalf("echo = (%q, %v), want frag-ok", got, err)
	}
	if gotInit := initialCount.Load(); gotInit < 2 {
		t.Fatalf("expected fragmented outer QUIC Initial (>=2 datagrams), got %d", gotInit)
	}
}

func TestConnectIPServerRejections(t *testing.T) {
	cases := []struct {
		name            string
		enableDatagrams bool
		statusCode      int
		capsuleHeader   string
	}{
		{name: "no_datagrams", enableDatagrams: false, statusCode: http.StatusOK, capsuleHeader: "?1"},
		{name: "http_407", enableDatagrams: true, statusCode: http.StatusProxyAuthRequired, capsuleHeader: "?1"},
		{name: "missing_capsule_header", enableDatagrams: true, statusCode: http.StatusOK, capsuleHeader: ""},
		{name: "false_capsule_header", enableDatagrams: true, statusCode: http.StatusOK, capsuleHeader: "?0"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hub := newMemUDPHub(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, nil)
			cert := newTestCert(t, "masque.example.com")
			srv := &http3.Server{
				TLSConfig:       &tls.Config{Certificates: []tls.Certificate{cert}},
				EnableDatagrams: tc.enableDatagrams,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tc.capsuleHeader != "" {
						w.Header().Set(http3.CapsuleProtocolHeader, tc.capsuleHeader)
					}
					w.WriteHeader(tc.statusCode)
				}),
			}
			go func() { _ = srv.Serve(hub) }()
			t.Cleanup(func() {
				_ = srv.Close()
				_ = hub.Close()
			})

			ep, err := NewConnectIP(ConnectIPConfig{
				Name:     "reject-" + tc.name,
				Address:  "masque.example.com:443",
				Insecure: true,
				IPv4:     true,
				Timeout:  2 * time.Second,
				OpenPacketConn: func(context.Context, string, int, string, quic.WriteOptions, bool) (net.PacketConn, *net.UDPAddr, error) {
					return hub.openClient(), hub.serverAddr, nil
				},
			})
			if err != nil {
				t.Fatalf("NewConnectIP: %v", err)
			}
			defer ep.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if _, err := ep.DialTCP(ctx, netip.MustParseAddrPort("198.51.100.10:8080")); err == nil {
				t.Fatalf("expected DialTCP to fail for %s", tc.name)
			}
		})
	}
}

func TestConnectIPReconnectAfterSessionDrop(t *testing.T) {
	ts := startTestConnectIPServer(t, nil)
	ep, err := NewConnectIP(ConnectIPConfig{
		Name:           "connect-ip-reconnect",
		Address:        "masque.example.com:443",
		Insecure:       true,
		IPv4:           true,
		OpenPacketConn: ts.openPacketConn,
	})
	if err != nil {
		t.Fatalf("NewConnectIP: %v", err)
	}
	defer ep.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c1, err := ep.DialTCP(ctx, netip.AddrPortFrom(ts.peerIP4, 8080))
	if err != nil {
		t.Fatalf("first DialTCP: %v", err)
	}
	_ = c1.Close()

	ts.mu.Lock()
	if len(ts.activeStreams) > 0 {
		_ = ts.activeStreams[0].Close()
	}
	ts.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !ep.LocalAddr().IsValid() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	c2, err := ep.DialTCP(ctx, netip.AddrPortFrom(ts.peerIP4, 8080))
	if err != nil {
		t.Fatalf("second DialTCP after reconnect: %v", err)
	}
	defer c2.Close()

	if _, err := c2.Write([]byte("reconnected")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("reconnected"))
	if _, err := io.ReadFull(c2, got); err != nil || string(got) != "reconnected" {
		t.Fatalf("echo after reconnect = (%q, %v)", got, err)
	}
	if ts.connectCount.Load() < 2 {
		t.Fatalf("expected at least 2 CONNECT-IP sessions, got %d", ts.connectCount.Load())
	}
}

func TestConnectIPStaticModeWithMTLSAndCustomURI(t *testing.T) {
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}

	peerIP4 := netip.MustParseAddr("198.51.100.10")
	peerIP6 := netip.MustParseAddr("2001:db8:2::10")
	s, ep := newPeerEchoStack(t, peerIP4, peerIP6)

	var (
		mu             sync.Mutex
		gotSNI         string
		gotAuthority   string
		gotPath        string
		clientKeyMatch bool
	)

	hub := newMemUDPHub(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, nil)
	srvCert := newTestCert(t, "proxy.example.com")
	srvPubDER, err := x509.MarshalPKIXPublicKey(srvCert.PrivateKey.(*ecdsa.PrivateKey).Public())
	if err != nil {
		t.Fatal(err)
	}
	srvPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: srvPubDER}))
	srv := &http3.Server{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{srvCert},
			ClientAuth:   tls.RequireAnyClientCert,
		},
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto != connectIPProtocol {
				http.Error(w, "bad method", http.StatusBadRequest)
				return
			}
			mu.Lock()
			if r.TLS != nil {
				gotSNI = r.TLS.ServerName
				if len(r.TLS.PeerCertificates) > 0 {
					clientKeyMatch = clientKey.PublicKey.Equal(r.TLS.PeerCertificates[0].PublicKey)
				}
			}
			gotAuthority = r.Host
			gotPath = r.URL.Path
			mu.Unlock()

			// Intentionally omit Capsule-Protocol response header and send no ADDRESS_ASSIGN/ROUTE_ADVERTISEMENT
			// capsules to verify static-address tunnel compatibility.
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()

			str := w.(http3.HTTPStreamer).HTTPStream()
			defer str.Close()

			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()

			go func() {
				var frame []byte
				for ctx.Err() == nil {
					pkt := ep.ReadContext(ctx)
					if pkt == nil {
						return
					}
					view := pkt.ToView()
					frame = quicvarint.Append(frame[:0], ipDatagramContextID)
					frame = append(frame, view.AsSlice()...)
					err := str.SendDatagram(frame)
					view.Release()
					pkt.DecRef()
					if err != nil {
						return
					}
				}
			}()

			for {
				dg, err := str.ReceiveDatagram(ctx)
				if err != nil {
					return
				}
				cid, n, err := quicvarint.Parse(dg)
				if err != nil || cid != ipDatagramContextID {
					continue
				}
				raw := dg[n:]
				if len(raw) < header.IPv4MinimumSize {
					continue
				}
				var proto tcpip.NetworkProtocolNumber
				switch raw[0] >> 4 {
				case 4:
					proto = ipv4.ProtocolNumber
				case 6:
					proto = ipv6.ProtocolNumber
				default:
					continue
				}
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
				ep.InjectInbound(proto, pkt)
				pkt.DecRef()
			}
		}),
	}
	go func() { _ = srv.Serve(hub) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = hub.Close()
		s.Close()
		ep.Close()
		s.Wait()
	})

	// Verify wrong pinned public_key fails handshake when insecure is false.
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongPubDER, err := x509.MarshalPKIXPublicKey(&wrongKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	badPin, err := NewConnectIP(ConnectIPConfig{
		Name:       "static-bad-pin",
		Address:    "proxy.example.com:443",
		Insecure:   false,
		IPv4:       true,
		Timeout:    2 * time.Second,
		PrivateKey: base64.StdEncoding.EncodeToString(clientDER),
		PublicKey:  base64.StdEncoding.EncodeToString(wrongPubDER),
		Settings: &tunnel.Settings{
			URI:     "https://tunnel.example.net/",
			IP4Addr: "172.16.0.2",
		},
		OpenPacketConn: func(context.Context, string, int, string, quic.WriteOptions, bool) (net.PacketConn, *net.UDPAddr, error) {
			return hub.openClient(), hub.serverAddr, nil
		},
	})
	if err != nil {
		t.Fatalf("NewConnectIP bad pin: %v", err)
	}
	badCtx, badCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, badErr := badPin.DialTCP(badCtx, netip.AddrPortFrom(peerIP4, 8080))
	badCancel()
	_ = badPin.Close()
	if badErr == nil {
		t.Fatal("expected handshake failure with mismatched public_key")
	}

	// Verify matching pinned public_key succeeds without insecure hint.
	cip, err := NewConnectIP(ConnectIPConfig{
		Name:       "static-mtls",
		Address:    "proxy.example.com:443",
		Insecure:   false,
		IPv4:       true,
		IPv6:       true,
		PrivateKey: base64.StdEncoding.EncodeToString(clientDER),
		PublicKey:  srvPubPEM,
		Settings: &tunnel.Settings{
			URI:     "https://tunnel.example.net/",
			IP4Addr: "172.16.0.2",
			IP6Addr: "2001:db8:1::2",
		},
		OpenPacketConn: func(context.Context, string, int, string, quic.WriteOptions, bool) (net.PacketConn, *net.UDPAddr, error) {
			return hub.openClient(), hub.serverAddr, nil
		},
	})
	if err != nil {
		t.Fatalf("NewConnectIP static+mTLS: %v", err)
	}
	defer cip.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// IPv4 TCP echo
	c4, err := cip.DialTCP(ctx, netip.AddrPortFrom(peerIP4, 8080))
	if err != nil {
		t.Fatalf("DialTCP IPv4: %v", err)
	}
	if _, err := c4.Write([]byte("static-tcp4")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("static-tcp4"))
	if _, err := io.ReadFull(c4, got); err != nil || string(got) != "static-tcp4" {
		t.Fatalf("TCP4 echo = (%q, %v)", got, err)
	}
	_ = c4.Close()

	// IPv6 UDP echo
	uc6, err := cip.DialUDP(netip.AddrPortFrom(peerIP6, 9090))
	if err != nil {
		t.Fatalf("DialUDP IPv6: %v", err)
	}
	_ = uc6.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := uc6.Write([]byte("static-udp6")); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 64)
	n, err := uc6.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "static-udp6" {
		t.Fatalf("UDP6 echo = (%q, %v)", ubuf[:n], err)
	}
	_ = uc6.Close()

	mu.Lock()
	defer mu.Unlock()
	if gotSNI != "proxy.example.com" {
		t.Fatalf("TLS SNI = %q, want proxy.example.com", gotSNI)
	}
	if gotAuthority != "tunnel.example.net" || gotPath != "/" {
		t.Fatalf("CONNECT-IP request = (%q, %q), want (tunnel.example.net, /)", gotAuthority, gotPath)
	}
	if !clientKeyMatch {
		t.Fatal("server did not receive mTLS client certificate matching configured private_key")
	}
}
