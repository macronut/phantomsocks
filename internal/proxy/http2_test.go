package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/quic"
)

func newHTTP2TestCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type h2TestRing struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newH2TestRing() *h2TestRing {
	r := &h2TestRing{}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *h2TestRing) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.buf.Len() == 0 {
		if r.closed {
			return 0, io.EOF
		}
		r.cond.Wait()
	}
	return r.buf.Read(p)
}

func (r *h2TestRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, net.ErrClosed
	}
	n, err := r.buf.Write(p)
	r.cond.Broadcast()
	return n, err
}

func (r *h2TestRing) Close() {
	r.mu.Lock()
	r.closed = true
	r.cond.Broadcast()
	r.mu.Unlock()
}

type h2TestPipeEnd struct {
	r    *h2TestRing
	w    *h2TestRing
	addr net.Addr
}

func newH2TestStreamPair() (net.Conn, net.Conn) {
	a2b := newH2TestRing()
	b2a := newH2TestRing()
	return &h2TestPipeEnd{r: b2a, w: a2b, addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}},
		&h2TestPipeEnd{r: a2b, w: b2a, addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}}
}

func (e *h2TestPipeEnd) Read(p []byte) (int, error)  { return e.r.Read(p) }
func (e *h2TestPipeEnd) Write(p []byte) (int, error) { return e.w.Write(p) }
func (e *h2TestPipeEnd) Close() error {
	e.r.Close()
	e.w.Close()
	return nil
}
func (e *h2TestPipeEnd) LocalAddr() net.Addr              { return e.addr }
func (e *h2TestPipeEnd) RemoteAddr() net.Addr             { return e.addr }
func (e *h2TestPipeEnd) SetDeadline(time.Time) error      { return nil }
func (e *h2TestPipeEnd) SetReadDeadline(time.Time) error  { return nil }
func (e *h2TestPipeEnd) SetWriteDeadline(time.Time) error { return nil }

type testHTTP2ProxyServer struct {
	tlsCfg               *tls.Config
	wantAuth             string
	enableExtendedConn   bool
	capsuleHeader        string
	connectUDPStatusCode int
	headerTableSize      *uint32

	mu          sync.Mutex
	gotTCPHosts []string
	gotUDPPaths []string
	gotAuthSens atomic.Bool
	connCount   atomic.Int32
	activeConns []net.Conn
}

func (ts *testHTTP2ProxyServer) openConn(context.Context, string, int, masque.OuterTCPConfig) (net.Conn, error) {
	cPipe, sPipe := newH2TestStreamPair()
	ts.mu.Lock()
	ts.activeConns = append(ts.activeConns, sPipe)
	ts.mu.Unlock()
	go ts.serve(tls.Server(sPipe, ts.tlsCfg.Clone()))
	return cPipe, nil
}

func (ts *testHTTP2ProxyServer) serve(tc *tls.Conn) {
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		return
	}
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(tc, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}
	ts.connCount.Add(1)

	fr := http2.NewFramer(tc, tc)
	tableSize := uint32(4096)
	if ts.headerTableSize != nil {
		tableSize = *ts.headerTableSize
	}
	fr.ReadMetaHeaders = hpack.NewDecoder(tableSize, nil)

	var writeMu sync.Mutex
	writeHeaders := func(streamID uint32, endStream bool, fields ...hpack.HeaderField) error {
		var buf bytes.Buffer
		enc := hpack.NewEncoder(&buf)
		for _, hf := range fields {
			_ = enc.WriteField(hf)
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		return fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      streamID,
			BlockFragment: buf.Bytes(),
			EndHeaders:    true,
			EndStream:     endStream,
		})
	}
	writeData := func(streamID uint32, p []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return fr.WriteData(streamID, false, p)
	}

	settings := []http2.Setting{
		{ID: http2.SettingInitialWindowSize, Val: 4 << 20},
	}
	if ts.enableExtendedConn {
		settings = append(settings, http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1})
	}
	if ts.headerTableSize != nil {
		settings = append(settings, http2.Setting{ID: http2.SettingHeaderTableSize, Val: *ts.headerTableSize})
	}
	writeMu.Lock()
	err := fr.WriteSettings(settings...)
	if err == nil {
		err = fr.WriteWindowUpdate(0, (4<<20)-65535)
	}
	writeMu.Unlock()
	if err != nil {
		return
	}

	type streamState struct {
		isUDP bool
		pipe  *h2TestRing
	}
	streams := make(map[uint32]*streamState)

	for {
		f, err := fr.ReadFrame()
		if err != nil {
			for _, st := range streams {
				st.pipe.Close()
			}
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				writeMu.Lock()
				_ = fr.WriteSettingsAck()
				writeMu.Unlock()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				writeMu.Lock()
				_ = fr.WritePing(true, f.Data)
				writeMu.Unlock()
			}
		case *http2.MetaHeadersFrame:
			hdrs := make(map[string]string)
			for _, hf := range f.Fields {
				hdrs[hf.Name] = hf.Value
				if hf.Name == "proxy-authorization" && hf.Sensitive {
					ts.gotAuthSens.Store(true)
				}
			}
			if hdrs[":method"] != http.MethodConnect {
				_ = writeHeaders(f.StreamID, true, hpack.HeaderField{Name: ":status", Value: "405"})
				continue
			}
			if ts.wantAuth != "" && hdrs["proxy-authorization"] != ts.wantAuth {
				_ = writeHeaders(f.StreamID, true, hpack.HeaderField{Name: ":status", Value: "407"})
				continue
			}

			switch hdrs[":protocol"] {
			case "":
				// RFC 9113 Section 8.5 CONNECT MUST NOT include :scheme or :path.
				if hdrs[":scheme"] != "" || hdrs[":path"] != "" || hdrs[":authority"] == "" {
					_ = writeHeaders(f.StreamID, true, hpack.HeaderField{Name: ":status", Value: "400"})
					continue
				}
				ts.mu.Lock()
				ts.gotTCPHosts = append(ts.gotTCPHosts, hdrs[":authority"])
				ts.mu.Unlock()
				_ = writeHeaders(f.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
				st := &streamState{isUDP: false, pipe: newH2TestRing()}
				streams[f.StreamID] = st
				go func(id uint32, p *h2TestRing) {
					buf := make([]byte, 4096)
					for {
						n, err := p.Read(buf)
						if err != nil {
							return
						}
						if err := writeData(id, append([]byte("tcp:"), buf[:n]...)); err != nil {
							return
						}
					}
				}(f.StreamID, st.pipe)

			case connectUDPProtocol:
				ts.mu.Lock()
				ts.gotUDPPaths = append(ts.gotUDPPaths, hdrs[":path"])
				ts.mu.Unlock()
				status := ts.connectUDPStatusCode
				if status == 0 {
					status = http.StatusOK
				}
				respFields := []hpack.HeaderField{{Name: ":status", Value: string(rune('0'+status/100)) + string(rune('0'+(status/10)%10)) + string(rune('0'+status%10))}}
				if ts.capsuleHeader != "" {
					respFields = append(respFields, hpack.HeaderField{Name: "capsule-protocol", Value: ts.capsuleHeader})
				}
				_ = writeHeaders(f.StreamID, status != http.StatusOK, respFields...)
				if status != http.StatusOK {
					continue
				}
				st := &streamState{isUDP: true, pipe: newH2TestRing()}
				streams[f.StreamID] = st
				go func(id uint32, p *h2TestRing) {
					// Send an unknown capsule + non-zero context DATAGRAM capsule to verify client filtering.
					var noise []byte
					noise = quic.AppendCapsule(noise, 0x99, []byte("skip"))
					noise = quic.AppendVarint(noise, capsuleTypeDatagram)
					noise = quic.AppendVarint(noise, 5)
					noise = quic.AppendVarint(noise, 7)
					noise = append(noise, "drop"...)
					_ = writeData(id, noise)

					parser := quic.NewCapsuleParser(p)
					for {
						ct, cr, err := parser.Next()
						if err != nil {
							return
						}
						if ct != capsuleTypeDatagram {
							_, _ = io.Copy(io.Discard, cr)
							continue
						}
						dg, err := io.ReadAll(cr)
						if err != nil {
							return
						}
						cid, n, err := quic.ParseVarint(dg)
						if err != nil || cid != connectUDPDatagramCtxID {
							continue
						}
						reply := append([]byte("udp:"), dg[n:]...)
						var out []byte
						out = quic.AppendVarint(out, capsuleTypeDatagram)
						out = quic.AppendVarint(out, uint64(1+len(reply)))
						out = quic.AppendVarint(out, connectUDPDatagramCtxID)
						out = append(out, reply...)
						if err := writeData(id, out); err != nil {
							return
						}
					}
				}(f.StreamID, st.pipe)

			default:
				_ = writeHeaders(f.StreamID, true, hpack.HeaderField{Name: ":status", Value: "501"})
			}

		case *http2.DataFrame:
			if st := streams[f.StreamID]; st != nil {
				if data := f.Data(); len(data) > 0 {
					_, _ = st.pipe.Write(data)
					writeMu.Lock()
					_ = fr.WriteWindowUpdate(0, uint32(len(data)))
					_ = fr.WriteWindowUpdate(f.StreamID, uint32(len(data)))
					writeMu.Unlock()
				}
				if f.StreamEnded() {
					st.pipe.Close()
					delete(streams, f.StreamID)
				}
			}
		case *http2.RSTStreamFrame:
			if st := streams[f.StreamID]; st != nil {
				st.pipe.Close()
				delete(streams, f.StreamID)
			}
		}
	}
}

func TestHTTP2ProxyConnectAndConnectUDP(t *testing.T) {
	const wantAuth = "Basic dXNlcjpwYXNz"
	cert := newHTTP2TestCert(t, "proxy.example.com")
	srv := &testHTTP2ProxyServer{
		tlsCfg: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{http2.NextProtoTLS},
		},
		wantAuth:           wantAuth,
		enableExtendedConn: true,
		capsuleHeader:      "?1",
	}
	t.Cleanup(func() {
		closeAllHTTP2Clients()
		srv.mu.Lock()
		for _, c := range srv.activeConns {
			_ = c.Close()
		}
		srv.mu.Unlock()
	})

	prevOpener := http2OpenOuterConn
	http2OpenOuterConn = srv.openConn
	t.Cleanup(func() { http2OpenOuterConn = prevOpener })

	// 1. ProtocolHTTP with hint "h2" (NO udp hint): TCP CONNECT works, UDP CONNECT-UDP rejected.
	obTCPOnly := &config.Outbound{
		Protocol:      config.ProtocolHTTP,
		Address:       "proxy.example.com:443",
		Authorization: wantAuth,
		Hints: config.Hints{
			HTTP: config.HTTPHintHTTP2,
			TLS:  config.TLSHintInsecure,
		},
		Timeout: 5000,
	}
	if _, err := DialUDP(obTCPOnly, "198.51.100.1", 53); err == nil {
		t.Fatal("expected HTTP/2 DialUDP without udp hint to fail")
	}

	// 2. ProtocolHTTP with hint "h2,udp": multiplexed RFC 9113 §8.5 TCP + RFC 9298 UDP on one connection.
	ob := &config.Outbound{
		Protocol:      config.ProtocolHTTP,
		Address:       "proxy.example.com:443",
		Authorization: wantAuth,
		Hints: config.Hints{
			HTTP: config.HTTPHintHTTP2,
			UDP:  config.UDPHintUDP,
			TLS:  config.TLSHintInsecure,
		},
		Timeout: 5000,
	}

	c1, sender, err := DialTCP(ob, "example.com", 443, []byte("hello"), 0, 0)
	if err != nil {
		t.Fatalf("DialTCP(h2) #1: %v", err)
	}
	if sender != nil {
		t.Fatalf("expected nil sender for h2 proxy, got %v", sender)
	}
	c2, _, err := DialTCP(ob, "other.example.com", 8443, []byte("world"), 0, 0)
	if err != nil {
		t.Fatalf("DialTCP(h2) #2: %v", err)
	}

	got1 := make([]byte, len("tcp:hello"))
	if _, err := io.ReadFull(c1, got1); err != nil || string(got1) != "tcp:hello" {
		t.Fatalf("tcp #1 echo = (%q, %v)", got1, err)
	}
	got2 := make([]byte, len("tcp:world"))
	if _, err := io.ReadFull(c2, got2); err != nil || string(got2) != "tcp:world" {
		t.Fatalf("tcp #2 echo = (%q, %v)", got2, err)
	}
	_ = c1.Close()
	_ = c2.Close()

	// Multiplexed RFC 9298 CONNECT-UDP over the exact same HTTP/2 connection.
	u, err := DialUDP(ob, "2001:db8::53", 53)
	if err != nil {
		t.Fatalf("DialUDP(h2): %v", err)
	}
	_ = u.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := u.Write([]byte("ping")); err != nil {
		t.Fatalf("udp Write: %v", err)
	}
	ubuf := make([]byte, 64)
	n, err := u.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "udp:ping" {
		t.Fatalf("udp echo = (%q, %v), want udp:ping", ubuf[:n], err)
	}
	_ = u.Close()

	if gotConns := srv.connCount.Load(); gotConns != 1 {
		t.Fatalf("expected 1 multiplexed HTTP/2 connection for 2 TCP + 1 UDP streams, got %d", gotConns)
	}

	srv.mu.Lock()
	if len(srv.gotTCPHosts) != 2 || srv.gotTCPHosts[0] != "example.com:443" || srv.gotTCPHosts[1] != "other.example.com:8443" {
		srv.mu.Unlock()
		t.Fatalf("unexpected TCP CONNECT authorities: %v", srv.gotTCPHosts)
	}
	if len(srv.gotUDPPaths) != 1 || srv.gotUDPPaths[0] != "/.well-known/masque/udp/2001%3Adb8%3A%3A53/53/" {
		srv.mu.Unlock()
		t.Fatalf("unexpected UDP CONNECT-UDP paths: %v", srv.gotUDPPaths)
	}
	// Drop underlying HTTP/2 connection and verify transparent reconnect.
	_ = srv.activeConns[0].Close()
	srv.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		http2Pool.mu.Lock()
		cl := http2Pool.clients[ob]
		http2Pool.mu.Unlock()
		if cl != nil && cl.activeConn() == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	c3, _, err := DialTCP(ob, "reconn.example.com", 443, []byte("again"), 0, 0)
	if err != nil {
		t.Fatalf("DialTCP(h2) after reconnect: %v", err)
	}
	got3 := make([]byte, len("tcp:again"))
	if _, err := io.ReadFull(c3, got3); err != nil || string(got3) != "tcp:again" {
		t.Fatalf("tcp reconnect echo = (%q, %v)", got3, err)
	}
	_ = c3.Close()
	if srv.connCount.Load() < 2 {
		t.Fatalf("expected reconnect to establish a 2nd HTTP/2 connection, got %d", srv.connCount.Load())
	}
}

func TestHTTP2ConnectUDPRejections(t *testing.T) {
	cases := []struct {
		name          string
		enableExtConn bool
		capsuleHeader string
		statusCode    int
	}{
		{name: "no_extended_connect", enableExtConn: false, capsuleHeader: "?1", statusCode: http.StatusOK},
		{name: "missing_capsule", enableExtConn: true, capsuleHeader: "", statusCode: http.StatusOK},
		{name: "false_capsule", enableExtConn: true, capsuleHeader: "?0", statusCode: http.StatusOK},
		{name: "http_403", enableExtConn: true, capsuleHeader: "?1", statusCode: http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := newHTTP2TestCert(t, "proxy.example.com")
			srv := &testHTTP2ProxyServer{
				tlsCfg: &tls.Config{
					Certificates: []tls.Certificate{cert},
					NextProtos:   []string{http2.NextProtoTLS},
				},
				enableExtendedConn:   tc.enableExtConn,
				capsuleHeader:        tc.capsuleHeader,
				connectUDPStatusCode: tc.statusCode,
			}
			t.Cleanup(func() {
				closeAllHTTP2Clients()
				srv.mu.Lock()
				for _, c := range srv.activeConns {
					_ = c.Close()
				}
				srv.mu.Unlock()
			})

			prevOpener := http2OpenOuterConn
			http2OpenOuterConn = srv.openConn
			t.Cleanup(func() { http2OpenOuterConn = prevOpener })

			ob := &config.Outbound{
				Protocol: config.ProtocolHTTP,
				Address:  "proxy.example.com:443",
				Hints: config.Hints{
					HTTP: config.HTTPHintHTTP2,
					UDP:  config.UDPHintUDP,
					TLS:  config.TLSHintInsecure,
				},
				Timeout: 2000,
			}
			if _, err := DialUDP(ob, "198.51.100.1", 53); err == nil {
				t.Fatalf("expected HTTP/2 DialUDP to fail for %s", tc.name)
			}
		})
	}
}

func TestHTTP1ConnectUDPUpgrade(t *testing.T) {
	const wantAuth = "Basic dXNlcjpwYXNz"
	cert := newHTTP2TestCert(t, "proxy.example.com")

	runCase := func(t *testing.T, useTLS bool) {
		t.Helper()
		var gotPath, gotUpgrade, gotAuth string
		var mu sync.Mutex

		prevOpener := http1OpenOuterConn
		http1OpenOuterConn = func(context.Context, string, int, masque.OuterTCPConfig) (net.Conn, error) {
			cPipe, sPipe := newH2TestStreamPair()
			go func() {
				var conn net.Conn = sPipe
				if useTLS {
					tc := tls.Server(sPipe, &tls.Config{
						Certificates: []tls.Certificate{cert},
						NextProtos:   []string{"http/1.1"},
					})
					if err := tc.Handshake(); err != nil {
						_ = tc.Close()
						return
					}
					conn = tc
				}
				defer conn.Close()

				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				mu.Lock()
				gotPath = req.RequestURI
				gotUpgrade = req.Header.Get("Upgrade")
				gotAuth = req.Header.Get("Proxy-Authorization")
				mu.Unlock()

				resp := "HTTP/1.1 101 Switching Protocols\r\n" +
					"Connection: Upgrade\r\n" +
					"Upgrade: connect-udp\r\n" +
					"Capsule-Protocol: ?1\r\n\r\n"
				// Send response headers plus an unknown capsule in the same write to verify bufio preservation.
				var out bytes.Buffer
				out.WriteString(resp)
				out.Write(quic.AppendCapsule(nil, 0x99, []byte("skip")))
				if _, err := conn.Write(out.Bytes()); err != nil {
					return
				}

				parser := quic.NewCapsuleParser(br)
				for {
					ct, cr, err := parser.Next()
					if err != nil {
						return
					}
					if ct != capsuleTypeDatagram {
						_, _ = io.Copy(io.Discard, cr)
						continue
					}
					dg, err := io.ReadAll(cr)
					if err != nil {
						return
					}
					cid, n, err := quic.ParseVarint(dg)
					if err != nil || cid != connectUDPDatagramCtxID {
						continue
					}
					reply := append([]byte("h1udp:"), dg[n:]...)
					var frame []byte
					frame = quic.AppendVarint(frame, capsuleTypeDatagram)
					frame = quic.AppendVarint(frame, uint64(1+len(reply)))
					frame = quic.AppendVarint(frame, connectUDPDatagramCtxID)
					frame = append(frame, reply...)
					if _, err := conn.Write(frame); err != nil {
						return
					}
				}
			}()
			return cPipe, nil
		}
		t.Cleanup(func() { http1OpenOuterConn = prevOpener })

		ob := &config.Outbound{
			Protocol:      config.ProtocolHTTP,
			Address:       "proxy.example.com:8080",
			Authorization: wantAuth,
			Hints: config.Hints{
				UDP: config.UDPHintUDP,
				TLS: config.TLSHintInsecure,
			},
			Timeout: 5000,
		}
		if useTLS {
			ob.Address = "proxy.example.com:443"
			ob.Hints.HTTP = config.HTTPHintHTTPS
		}

		u, err := DialUDP(ob, "2001:db8::53", 53)
		if err != nil {
			t.Fatalf("DialUDP(http1 tls=%v): %v", useTLS, err)
		}
		defer u.Close()

		if _, err := u.Write([]byte("ping")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		buf := make([]byte, 64)
		n, err := u.Read(buf)
		if err != nil || string(buf[:n]) != "h1udp:ping" {
			t.Fatalf("Read = (%q, %v), want h1udp:ping", buf[:n], err)
		}

		mu.Lock()
		defer mu.Unlock()
		if gotPath != "/.well-known/masque/udp/2001%3Adb8%3A%3A53/53/" || gotUpgrade != connectUDPProtocol || gotAuth != wantAuth {
			t.Fatalf("unexpected upgrade request: path=%q upgrade=%q auth=%q", gotPath, gotUpgrade, gotAuth)
		}
	}

	t.Run("plain_http1", func(t *testing.T) { runCase(t, false) })
	t.Run("https_http1", func(t *testing.T) { runCase(t, true) })

	t.Run("without_udp_hint_rejected", func(t *testing.T) {
		ob := &config.Outbound{
			Protocol: config.ProtocolHTTP,
			Address:  "proxy.example.com:8080",
		}
		if _, err := DialUDP(ob, "198.51.100.1", 53); err == nil {
			t.Fatal("expected HTTP/1.1 DialUDP without udp hint to fail")
		}
	})

	t.Run("rejects_non_101_or_bad_capsule", func(t *testing.T) {
		badResponses := []string{
			"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCapsule-Protocol: ?1\r\n\r\n",
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?0\r\n\r\n",
		}
		for _, rawResp := range badResponses {
			prevOpener := http1OpenOuterConn
			http1OpenOuterConn = func(context.Context, string, int, masque.OuterTCPConfig) (net.Conn, error) {
				cPipe, sPipe := newH2TestStreamPair()
				go func() {
					defer sPipe.Close()
					br := bufio.NewReader(sPipe)
					_, _ = http.ReadRequest(br)
					_, _ = io.WriteString(sPipe, rawResp)
				}()
				return cPipe, nil
			}
			ob := &config.Outbound{
				Protocol: config.ProtocolHTTP,
				Address:  "proxy.example.com:8080",
				Hints:    config.Hints{UDP: config.UDPHintUDP},
				Timeout:  2000,
			}
			_, err := DialUDP(ob, "198.51.100.1", 53)
			http1OpenOuterConn = prevOpener
			if err == nil {
				t.Fatalf("expected DialUDP to reject response %q", rawResp)
			}
		}
	})
}

func TestCapsuleConnectUDPConnTruncatedVarintEOF(t *testing.T) {
	// Empty DATAGRAM capsule (type=0, len=0) followed by a valid capsule (type=0, len=3, ctx=0, "hi").
	valid := []byte{
		0x00, 0x00,
		0x00, 0x03, 0x00, 'h', 'i',
	}
	c := NewCapsuleConnectUDPConn(&net.TCPConn{}, bytes.NewReader(valid), nil)
	buf := make([]byte, 16)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("Read after empty capsule = (%q, %v), want (\"hi\", nil)", buf[:n], err)
	}

	// DATAGRAM capsule declaring len=5 whose stream cuts mid-2-byte varint must return io.ErrUnexpectedEOF.
	truncated := []byte{0x00, 0x05, 0x40}
	ct := NewCapsuleConnectUDPConn(&net.TCPConn{}, bytes.NewReader(truncated), nil)
	if _, err := ct.Read(buf); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Read truncated varint err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestHTTP2ProxyConnFIFOControlQueue(t *testing.T) {
	cPipe, sPipe := net.Pipe()
	defer cPipe.Close()
	defer sPipe.Close()
	done := make(chan struct{})
	defer close(done)

	bw := bufio.NewWriterSize(cPipe, 4096)
	c := &http2ProxyConn{
		done: done,
		writeQ: netutil.NewFrameWriteQueue(netutil.FrameWriteQueueConfig{
			Conn:   cPipe,
			Writer: bw,
			StopCh: done,
		}),
	}
	const count = 300
	var order []int
	var mu sync.Mutex
	for i := range count {
		idx := i
		c.enqueueCtrlAsync(func() error {
			mu.Lock()
			order = append(order, idx)
			mu.Unlock()
			return nil
		})
	}
	go c.writeQ.Run()
	if err := c.enqueueWriteSync(func() error { return nil }, true); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != count {
		t.Fatalf("got %d ops, want %d", len(order), count)
	}
	for i, got := range order {
		if got != i {
			t.Fatalf("control frame reordered at %d: got %d", i, got)
		}
	}
}

func TestHTTP2StreamDeadlinesAfterCloseAndRecvShrink(t *testing.T) {
	done := make(chan struct{})
	conn := &http2ProxyConn{
		streams: make(map[uint32]*http2ProxyStream),
		done:    done,
		writeQ: netutil.NewFrameWriteQueue(netutil.FrameWriteQueueConfig{
			StopCh: done,
		}),
	}
	st := newHTTP2ProxyStream(conn, 1, 65535, &net.TCPAddr{})

	// Push >64 chunks and drain them; backing slice should shrink.
	for range 100 {
		st.pushData([]byte("x"))
	}
	buf := make([]byte, 128)
	if n, err := st.Read(buf); err != nil || n != 100 {
		t.Fatalf("Read = (%d, %v), want (100, nil)", n, err)
	}
	st.recvMu.Lock()
	capAfter := cap(st.recvChunks)
	st.recvMu.Unlock()
	if capAfter != 0 {
		t.Fatalf("expected recvChunks cap == 0 after drain, got %d", capAfter)
	}

	// Setting deadlines on a closed stream must not schedule dangling timers.
	st.closeLocal(net.ErrClosed)
	_ = st.SetReadDeadline(time.Now().Add(time.Minute))
	_ = st.SetWriteDeadline(time.Now().Add(time.Minute))
	st.recvMu.Lock()
	rt := st.readTimer
	st.recvMu.Unlock()
	conn.mu.Lock()
	wt := st.writeTimer
	conn.mu.Unlock()
	if rt != nil || wt != nil {
		t.Fatalf("expected nil timers after close, got readTimer=%v writeTimer=%v", rt, wt)
	}
}

func TestHTTP2ProxyStreamFlowControlBound(t *testing.T) {
	st := newHTTP2ProxyStream(nil, 1, 65535, nil)
	chunk := make([]byte, 64<<10)
	for i := range int(http2RecvWindowSize) / len(chunk) {
		if err := st.pushData(chunk); err != nil {
			t.Fatalf("pushData #%d failed unexpectedly: %v", i, err)
		}
	}
	err := st.pushData([]byte("overflow"))
	var se http2.StreamError
	if !errors.As(err, &se) || se.Code != http2.ErrCodeFlowControl {
		t.Fatalf("expected ErrCodeFlowControl, got %v", err)
	}
}

func TestHTTP2HandleWindowUpdateRemovesInvalidStream(t *testing.T) {
	testCases := []struct {
		name      string
		initWin   int64
		increment uint32
		wantCode  http2.ErrCode
	}{
		{name: "zero_increment", initWin: 65535, increment: 0, wantCode: http2.ErrCodeProtocol},
		{name: "window_overflow", initWin: http2MaxWindow, increment: 1, wantCode: http2.ErrCodeFlowControl},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cPipe, sPipe := net.Pipe()
			defer cPipe.Close()
			defer sPipe.Close()
			done := make(chan struct{})
			defer close(done)

			var rstMu sync.Mutex
			var rstFrames []http2.ErrCode

			bw := bufio.NewWriterSize(cPipe, 4096)
			fr := http2.NewFramer(bw, cPipe)
			conn := &http2ProxyConn{
				streams: make(map[uint32]*http2ProxyStream),
				fr:      fr,
				done:    done,
				writeQ: netutil.NewFrameWriteQueue(netutil.FrameWriteQueueConfig{
					Conn:   cPipe,
					Writer: bw,
					StopCh: done,
				}),
			}
			st := newHTTP2ProxyStream(conn, 1, tc.initWin, &net.TCPAddr{})
			conn.streams[1] = st

			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				sfr := http2.NewFramer(io.Discard, sPipe)
				for {
					f, err := sfr.ReadFrame()
					if err != nil {
						return
					}
					if rf, ok := f.(*http2.RSTStreamFrame); ok && rf.StreamID == 1 {
						rstMu.Lock()
						rstFrames = append(rstFrames, rf.ErrCode)
						rstMu.Unlock()
					}
				}
			}()
			go conn.writeQ.Run()

			wuf := &http2.WindowUpdateFrame{
				FrameHeader: http2.FrameHeader{
					Type:     http2.FrameWindowUpdate,
					Length:   4,
					StreamID: 1,
				},
				Increment: tc.increment,
			}

			if err := conn.handleWindowUpdate(wuf); err != nil {
				t.Fatalf("first handleWindowUpdate failed: %v", err)
			}
			conn.mu.Lock()
			_, stillPresent := conn.streams[1]
			conn.mu.Unlock()
			if stillPresent {
				t.Fatal("expected stream 1 to be deleted from c.streams after invalid WINDOW_UPDATE")
			}

			if err := conn.handleWindowUpdate(wuf); err != nil {
				t.Fatalf("second handleWindowUpdate failed: %v", err)
			}
			// Drain write queue so any queued RST_STREAM is flushed.
			if err := conn.enqueueWriteSync(func() error { return nil }, true); err != nil {
				t.Fatal(err)
			}
			_ = cPipe.Close()
			<-readDone

			rstMu.Lock()
			defer rstMu.Unlock()
			if len(rstFrames) != 1 {
				t.Fatalf("got %d RST_STREAM frames, want 1: %v", len(rstFrames), rstFrames)
			}
			if rstFrames[0] != tc.wantCode {
				t.Fatalf("RST_STREAM code = %v, want %v", rstFrames[0], tc.wantCode)
			}
		})
	}
}

func TestHTTP2ProxyHonorsPeerHeaderTableSizeZero(t *testing.T) {
	const wantAuth = "Basic dXNlcjpwYXNz"
	zero := uint32(0)
	cert := newHTTP2TestCert(t, "proxy.example.com")
	srv := &testHTTP2ProxyServer{
		tlsCfg: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{http2.NextProtoTLS},
		},
		wantAuth:        wantAuth,
		headerTableSize: &zero,
	}
	t.Cleanup(func() {
		closeAllHTTP2Clients()
		srv.mu.Lock()
		for _, c := range srv.activeConns {
			_ = c.Close()
		}
		srv.mu.Unlock()
	})

	prevOpener := http2OpenOuterConn
	http2OpenOuterConn = srv.openConn
	t.Cleanup(func() { http2OpenOuterConn = prevOpener })

	ob := &config.Outbound{
		Protocol:      config.ProtocolHTTP,
		Address:       "proxy.example.com:443",
		Authorization: wantAuth,
		Hints: config.Hints{
			HTTP: config.HTTPHintHTTP2,
			TLS:  config.TLSHintInsecure,
		},
		Timeout: 5000,
	}

	for i, msg := range []string{"first-stream", "second-stream"} {
		conn, _, err := DialTCP(ob, "echo.example.com", 443, []byte(msg), 0, 0)
		if err != nil {
			t.Fatalf("stream %d DialTCP failed: %v", i+1, err)
		}
		want := "tcp:" + msg
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(conn, buf); err != nil {
			_ = conn.Close()
			t.Fatalf("stream %d ReadFull failed: %v", i+1, err)
		}
		_ = conn.Close()
		if string(buf) != want {
			t.Fatalf("stream %d got %q, want %q", i+1, buf, want)
		}
	}
	if got := srv.connCount.Load(); got != 1 {
		t.Fatalf("expected 1 multiplexed HTTP/2 connection, got %d", got)
	}
	if !srv.gotAuthSens.Load() {
		t.Fatal("expected proxy-authorization to be encoded with HPACK Sensitive: true")
	}
}
