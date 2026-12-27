package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	xquic "golang.org/x/net/quic"
)

func startTestDoQServer(t *testing.T, tlsConf *tls.Config) (addr string, accepts *atomic.Int32, sawNonZeroID *atomic.Bool, closeAll func()) {
	t.Helper()

	srvTLS := tlsConf.Clone()
	srvTLS.NextProtos = []string{doqALPN}

	ep, err := xquic.Listen("udp4", "127.0.0.1:0", &xquic.Config{
		TLSConfig:      srvTLS,
		MaxIdleTimeout: doqIdleTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}

	var (
		acceptCount atomic.Int32
		badID       atomic.Bool
		mu          sync.Mutex
		conns       []*xquic.Conn
		wg          sync.WaitGroup
	)

	wg.Go(func() {
		for {
			conn, err := ep.Accept(context.Background())
			if err != nil {
				return
			}
			acceptCount.Add(1)
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()

			wg.Go(func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					wg.Go(func() {
						req, err := readFramedDNS(stream)
						if err != nil {
							stream.CloseRead()
							_ = stream.CloseWrite()
							return
						}
						// RFC 9250 §4.2.1: Message ID MUST be 0 on the wire.
						if len(req) >= 2 && (req[0] != 0 || req[1] != 0) {
							badID.Store(true)
						}
						resp := BuildServfail(req)
						frame := make([]byte, len(resp)+2)
						binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
						copy(frame[2:], resp)
						_, _ = stream.Write(frame)
						_ = stream.CloseWrite()
						stream.CloseRead()
					})
				}
			})
		}
	})

	closeAll = func() {
		mu.Lock()
		for _, c := range conns {
			c.Abort(nil)
		}
		conns = nil
		mu.Unlock()
	}

	t.Cleanup(func() {
		closeAll()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = ep.Close(ctx)
		wg.Wait()
	})

	return ep.LocalAddr().String(), &acceptCount, &badID, closeAll
}

func TestDoQKeepAliveReuseReconnectAndCertVerification(t *testing.T) {
	t.Logf("testing DoQ backend: %s", doqBackendName)

	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	tlsConf := certSrv.TLS.Clone()
	roots := testCertPool(certSrv.Certificate())
	certSrv.Close()

	addr, accepts, sawNonZeroID, closeServerConns := startTestDoQServer(t, tlsConf)
	req := PackRequest("example.com", 1, 0x5555, "", 0)

	// 1. Default DoQ must reject untrusted self-signed certificate.
	upUntrusted, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doq-untrusted",
		Address: "quic://" + addr,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upUntrusted.Close()
	if _, err := upUntrusted.Lookup(req, nil); err == nil {
		t.Fatal("expected default DoQ to reject untrusted self-signed certificate")
	} else {
		var unknownAuth x509.UnknownAuthorityError
		if !errors.As(err, &unknownAuth) {
			t.Fatalf("expected x509.UnknownAuthorityError, got %v", err)
		}
	}

	// 2. Explicit insecure hint accepts untrusted self-signed cert even with mismatched domain.
	upInsecure, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doq-insecure",
		Address: "quic://" + addr,
		Domain:  "wrong.example",
		Hint:    "insecure",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upInsecure.Close()
	resp, err := upInsecure.Lookup(req, nil)
	if err != nil {
		t.Fatalf("insecure DoQ lookup failed: %v", err)
	}
	if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != 0x5555 {
		t.Fatalf("unexpected DoQ response: %x", resp)
	}

	// 3. Trusted CA + keep-alive reuses a single QUIC connection across queries and reconnects on close.
	upKeepAlive, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doq-ka",
		Address: "quic://" + addr,
		Domain:  "example.com",
		Hint:    "keep-alive",
	})
	if err != nil {
		t.Fatal(err)
	}
	upKeepAlive.tlsConf.RootCAs = roots
	defer upKeepAlive.Close()

	before := accepts.Load()
	var customDialCalls atomic.Int32
	customDialers := &Dialers{
		OpenPacketConn: func(ctx context.Context, address, serverName, defaultPort string) (net.PacketConn, *net.UDPAddr, error) {
			customDialCalls.Add(1)
			raddr, err := resolveUDPAddr(ctx, address, defaultPort)
			if err != nil {
				return nil, nil, err
			}
			pc, err := net.ListenPacket("udp4", ":0")
			if err != nil {
				return nil, nil, err
			}
			return pc, raddr, nil
		},
	}

	for i := range 3 {
		resp, err := upKeepAlive.Lookup(req, customDialers)
		if err != nil {
			t.Fatalf("keep-alive DoQ query %d failed: %v", i, err)
		}
		if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != 0x5555 {
			t.Fatalf("unexpected DoQ response: %x", resp)
		}
	}
	if got := accepts.Load() - before; got != 1 {
		t.Fatalf("expected 1 QUIC connection with keep-alive, got %d", got)
	}
	if got := customDialCalls.Load(); got != 1 {
		t.Fatalf("expected 1 PacketConn dial with keep-alive, got %d", got)
	}

	closeServerConns()
	resp, err = upKeepAlive.Lookup(req, customDialers)
	if err != nil {
		t.Fatalf("reconnect DoQ query failed: %v", err)
	}
	if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != 0x5555 {
		t.Fatalf("unexpected DoQ response after reconnect: %x", resp)
	}
	if got := accepts.Load() - before; got != 2 {
		t.Fatalf("expected 2 QUIC connections after server abort + reconnect, got %d", got)
	}

	// 4. Without keep-alive, each query opens a new QUIC connection.
	upNoKA, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doq-noka",
		Address: "quic://" + addr,
		Domain:  "example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	upNoKA.tlsConf.RootCAs = roots
	defer upNoKA.Close()

	before = accepts.Load()
	for i := range 2 {
		if _, err := upNoKA.Lookup(req, nil); err != nil {
			t.Fatalf("non-keep-alive DoQ query %d failed: %v", i, err)
		}
	}
	if got := accepts.Load() - before; got != 2 {
		t.Fatalf("expected 2 new QUIC connections without keep-alive, got %d", got)
	}

	// 5. Trusted CA with mismatched Domain must fail hostname verification.
	upBadDomain, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doq-baddomain",
		Address: "quic://" + addr,
		Domain:  "wrong.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	upBadDomain.tlsConf.RootCAs = roots
	defer upBadDomain.Close()

	_, err = upBadDomain.Lookup(req, nil)
	var hostErr x509.HostnameError
	if !errors.As(err, &hostErr) {
		t.Fatalf("expected x509.HostnameError, got %v", err)
	}

	if sawNonZeroID.Load() {
		t.Fatal("DoQ client sent non-zero DNS Message ID on wire (violates RFC 9250 §4.2.1)")
	}
}

func TestDoQFrameBoundsAndZeroLengthReply(t *testing.T) {
	if _, _, err := encodeDoQFrame(nil); err == nil {
		t.Fatal("expected encodeDoQFrame to reject empty request")
	}
	if _, _, err := encodeDoQFrame(make([]byte, 0x10000)); err == nil {
		t.Fatal("expected encodeDoQFrame to reject >0xFFFF request")
	}
	if _, err := readFramedDNS(bytes.NewReader([]byte{0, 0})); err == nil {
		t.Fatal("expected readFramedDNS to reject zero-length frame")
	}
}
