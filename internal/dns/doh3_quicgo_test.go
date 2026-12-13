//go:build quicgo

package dns

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/quic-go/quic-go/http3"
)

func TestDoH3KeepAliveAndCertVerification(t *testing.T) {
	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	srvTLS := certSrv.TLS.Clone()
	roots := testCertPool(certSrv.Certificate())
	certSrv.Close()

	var protoMajor atomic.Int32
	srv := &http3.Server{
		TLSConfig: srvTLS,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			protoMajor.Store(int32(r.ProtoMajor))
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(BuildServfail(body))
		}),
	}

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = srv.Serve(pc)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})

	endpoint := "https://" + pc.LocalAddr().String() + "/dns-query"
	req := PackRequest("example.com", 1, 0x7777, "", 0)

	// 1. Default DoH3 rejects untrusted self-signed cert.
	upUntrusted, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doh3-untrusted",
		Address: endpoint,
		Hint:    "h3",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upUntrusted.Close()
	if _, err := upUntrusted.Lookup(req, nil); err == nil {
		t.Fatal("expected default DoH3 to reject untrusted cert")
	} else {
		var unknownAuth x509.UnknownAuthorityError
		if !errors.As(err, &unknownAuth) {
			t.Fatalf("expected x509.UnknownAuthorityError, got %v", err)
		}
	}

	// 2. Trusted CA + PreferHTTP3 callback + keep-alive reuses a single QUIC connection over HTTP/3.
	upKA, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doh3-ka",
		Address: endpoint,
		Domain:  "example.com",
		Hint:    "keep-alive",
	})
	if err != nil {
		t.Fatal(err)
	}
	upKA.tlsConf.RootCAs = roots
	defer upKA.Close()

	var dialCalls atomic.Int32
	customDialers := &Dialers{
		PreferHTTP3: func(address, serverName string) bool {
			return serverName == "example.com"
		},
		OpenPacketConn: func(ctx context.Context, address, serverName, defaultPort string) (net.PacketConn, *net.UDPAddr, error) {
			dialCalls.Add(1)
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
		resp, err := upKA.Lookup(req, customDialers)
		if err != nil {
			t.Fatalf("DoH3 keep-alive query %d failed: %v", i, err)
		}
		if len(resp) != len(req) || binary.BigEndian.Uint16(resp[:2]) != 0x7777 {
			t.Fatalf("unexpected DoH3 response: %x", resp)
		}
	}
	if got := protoMajor.Load(); got != 3 {
		t.Fatalf("expected HTTP/3 (ProtoMajor=3), got %d", got)
	}
	if got := dialCalls.Load(); got != 1 {
		t.Fatalf("expected 1 QUIC dial with keep-alive DoH3, got %d", got)
	}

	// 3. Explicit insecure hint accepts untrusted cert even with mismatched domain.
	upInsecure, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doh3-insecure",
		Address: endpoint,
		Domain:  "wrong.example",
		Hint:    "h3,insecure",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upInsecure.Close()
	if _, err := upInsecure.Lookup(req, nil); err != nil {
		t.Fatalf("insecure DoH3 query failed: %v", err)
	}

	// 4. Trusted CA with mismatched domain fails hostname verification.
	upBadDomain, err := NewUpstreamWithParams(UpstreamParams{
		Name:    "doh3-baddomain",
		Address: endpoint,
		Domain:  "wrong.example",
		Hint:    "h3",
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
}
