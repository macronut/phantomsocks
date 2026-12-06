package dns

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type countingListener struct {
	net.Listener
	accepts atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepts.Add(1)
	}
	return conn, err
}

func startTestDoTServer(t *testing.T, tlsConf *tls.Config, maxRequestsPerConn int) (addr string, accepts *atomic.Int32, closeAll func()) {
	t.Helper()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cntLn := &countingListener{Listener: rawLn}
	tlsLn := tls.NewListener(cntLn, tlsConf)

	var (
		mu    sync.Mutex
		conns []net.Conn
		wg    sync.WaitGroup
	)

	wg.Go(func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()

			wg.Go(func() {
				defer conn.Close()

				handled := 0
				for {
					var lenBuf [2]byte
					if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(lenBuf[:]))
					req := make([]byte, n)
					if _, err := io.ReadFull(conn, req); err != nil {
						return
					}
					resp := BuildServfail(req)
					frame := make([]byte, len(resp)+2)
					binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
					copy(frame[2:], resp)
					if _, err := conn.Write(frame); err != nil {
						return
					}
					handled++
					if maxRequestsPerConn > 0 && handled >= maxRequestsPerConn {
						return
					}
				}
			})
		}
	})

	closeAll = func() {
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		conns = nil
		mu.Unlock()
	}

	t.Cleanup(func() {
		tlsLn.Close()
		closeAll()
		wg.Wait()
	})

	return rawLn.Addr().String(), &cntLn.accepts, closeAll
}

func TestDoTKeepAliveReuseAndReconnect(t *testing.T) {
	// Borrow a generated self-signed certificate from httptest.
	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	tlsConf := certSrv.TLS.Clone()
	certSrv.Close()

	addr, accepts, closeServerConns := startTestDoTServer(t, tlsConf, 0)
	req := PackRequest("example.com", 1, 0x2222, "", 0)

	// With keep-alive enabled, consecutive queries reuse a single TLS connection.
	upKeepAlive, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "dot-ka",
		Address: "tls://" + addr,
		Hint:    "keep-alive",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upKeepAlive.Close()

	for i := range 3 {
		resp, err := upKeepAlive.Lookup(req, nil, nil)
		if err != nil {
			t.Fatalf("keep-alive query %d failed: %v", i, err)
		}
		if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != 0x2222 {
			t.Fatalf("unexpected DoT response: %x", resp)
		}
	}
	if got := accepts.Load(); got != 1 {
		t.Fatalf("expected 1 TLS connection with keep-alive, got %d", got)
	}

	// Simulate server closing the idle connection; client should transparently redial.
	closeServerConns()
	resp, err := upKeepAlive.Lookup(req, nil, nil)
	if err != nil {
		t.Fatalf("reconnect query failed: %v", err)
	}
	if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != 0x2222 {
		t.Fatalf("unexpected DoT response after reconnect: %x", resp)
	}
	if got := accepts.Load(); got != 2 {
		t.Fatalf("expected 2 TLS connections after server close + reconnect, got %d", got)
	}

	// Without keep-alive, each query opens a new TLS connection.
	upNoKA, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "dot-noka",
		Address: "tls://" + addr,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upNoKA.Close()

	before := accepts.Load()
	for i := range 2 {
		if _, err := upNoKA.Lookup(req, nil, nil); err != nil {
			t.Fatalf("non-keep-alive query %d failed: %v", i, err)
		}
	}
	if got := accepts.Load() - before; got != 2 {
		t.Fatalf("expected 2 new TLS connections without keep-alive, got %d", got)
	}
}

func TestDoHKeepAliveReuse(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(BuildServfail(body))
	}))
	cntLn := &countingListener{Listener: srv.Listener}
	srv.Listener = cntLn
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	req := PackRequest("example.com", 1, 0x3333, "", 0)

	// With keepalive hint, consecutive DoH requests reuse the same TLS/HTTP connection.
	upKeepAlive, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doh-ka",
		Address: srv.URL + "/dns-query",
		Hint:    "keepalive",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upKeepAlive.Close()

	for i := range 3 {
		resp, err := upKeepAlive.Lookup(req, nil, nil)
		if err != nil {
			t.Fatalf("DoH keepalive query %d failed: %v", i, err)
		}
		if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != 0x3333 {
			t.Fatalf("unexpected DoH response: %x", resp)
		}
	}
	if got := cntLn.accepts.Load(); got != 1 {
		t.Fatalf("expected 1 DoH connection with keepalive, got %d", got)
	}

	// Without keepalive, each DoH query opens a fresh connection.
	upNoKA, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doh-noka",
		Address: srv.URL + "/dns-query",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upNoKA.Close()

	before := cntLn.accepts.Load()
	for i := range 2 {
		if _, err := upNoKA.Lookup(req, nil, nil); err != nil {
			t.Fatalf("DoH non-keepalive query %d failed: %v", i, err)
		}
	}
	if got := cntLn.accepts.Load() - before; got != 2 {
		t.Fatalf("expected 2 new DoH connections without keepalive, got %d", got)
	}
}

func TestPooledTLSConnIdleExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &Upstream{}
		c1, s1 := net.Pipe()
		defer s1.Close()

		up.putPooledTLSConn(c1)
		time.Sleep(dotIdleTimeout / 2)
		got := up.getPooledTLSConn()
		if got != c1 {
			t.Fatalf("expected pooled conn before idle timeout, got %v", got)
		}

		up.putPooledTLSConn(c1)
		time.Sleep(dotIdleTimeout + time.Second)
		if got := up.getPooledTLSConn(); got != nil {
			got.Close()
			t.Fatalf("expected expired pooled conn to be discarded, got %v", got)
		}
	})
}
