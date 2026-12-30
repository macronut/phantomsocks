//go:build masque

package masque

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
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

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"github.com/macronut/phantomsocks/internal/quic"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/macronut/phantomsocks/internal/tunnel"
)

func newTestCert(t *testing.T, dnsName string) tls.Certificate {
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

func TestParseCapsuleProtocolHeader(t *testing.T) {
	ok, err := quic.ParseCapsuleProtocolHeader([]string{"?1"})
	if err != nil || !ok {
		t.Fatalf("?1: got (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = quic.ParseCapsuleProtocolHeader([]string{"?0"})
	if err != nil || ok {
		t.Fatalf("?0: got (%v, %v), want (false, nil)", ok, err)
	}
	for _, bad := range [][]string{nil, {"?1", "?1"}, {"1"}, {""}} {
		if _, err := quic.ParseCapsuleProtocolHeader(bad); err == nil {
			t.Fatalf("ParseCapsuleProtocolHeader(%v) succeeded, want error", bad)
		}
	}
}

func TestParseConnectIPURI(t *testing.T) {
	tests := []struct {
		raw      string
		wantHost string
		wantPort int
		wantPath string
		wantErr  bool
	}{
		{
			raw:      "masque.example.com:443",
			wantHost: "masque.example.com",
			wantPort: 443,
			wantPath: "/.well-known/masque/ip/*/*/",
		},
		{
			raw:      "https://masque.example.com:8443/.well-known/masque/ip/{target}/{ipproto}/",
			wantHost: "masque.example.com",
			wantPort: 8443,
			wantPath: "/.well-known/masque/ip/*/*/",
		},
		{
			raw:      "https://masque.example.com/custom-ip",
			wantHost: "masque.example.com",
			wantPort: 443,
			wantPath: "/custom-ip",
		},
		{
			raw:      "https://[2001:db8::1]:4443/ip",
			wantHost: "2001:db8::1",
			wantPort: 4443,
			wantPath: "/ip",
		},
		{raw: "", wantErr: true},
		{raw: "http://masque.example.com/", wantErr: true},
		{raw: "https://masque.example.com/{unknown}/", wantErr: true},
		{raw: "https://masque.example.com:99999/", wantErr: true},
	}

	for _, tc := range tests {
		u, host, port, err := parseConnectIPURI(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseConnectIPURI(%q) succeeded (%v), want error", tc.raw, u)
			}
			continue
		}
		if err != nil {
			t.Fatalf("parseConnectIPURI(%q) error = %v", tc.raw, err)
		}
		if host != tc.wantHost || port != tc.wantPort || u.Path != tc.wantPath {
			t.Fatalf("parseConnectIPURI(%q) = (%q, %d, %q), want (%q, %d, %q)",
				tc.raw, host, port, u.Path, tc.wantHost, tc.wantPort, tc.wantPath)
		}
	}
}

func TestConnectIPCapsulesRoundTripAndValidation(t *testing.T) {
	reqs := []requestedAddress{
		{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		{RequestID: 2, Prefix: netip.MustParsePrefix("2001:db8:1::/64")},
	}
	rawReq, err := encodeAddressRequest(reqs)
	if err != nil {
		t.Fatalf("encodeAddressRequest: %v", err)
	}
	gotReqs, err := decodeAddressRequest(bytes.NewReader(rawReq))
	if err != nil {
		t.Fatalf("decodeAddressRequest: %v", err)
	}
	if len(gotReqs) != len(reqs) || gotReqs[0] != reqs[0] || gotReqs[1] != reqs[1] {
		t.Fatalf("ADDRESS_REQUEST round-trip mismatch: got %+v, want %+v", gotReqs, reqs)
	}
	if _, err := encodeAddressRequest([]requestedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("0.0.0.0/32")}}); err == nil {
		t.Fatal("expected error for ADDRESS_REQUEST with RequestID=0")
	}

	assigns := []assignedAddress{
		{RequestID: 1, Prefix: netip.MustParsePrefix("10.200.0.2/32")},
		{RequestID: 2, Prefix: netip.MustParsePrefix("2001:db8:1::2/128")},
	}
	rawAssign, err := encodeAddressAssign(assigns)
	if err != nil {
		t.Fatalf("encodeAddressAssign: %v", err)
	}
	gotAssign, err := decodeAddressAssign(bytes.NewReader(rawAssign))
	if err != nil {
		t.Fatalf("decodeAddressAssign: %v", err)
	}
	if len(gotAssign) != len(assigns) || gotAssign[0] != assigns[0] || gotAssign[1] != assigns[1] {
		t.Fatalf("ADDRESS_ASSIGN round-trip mismatch: got %+v, want %+v", gotAssign, assigns)
	}
	badAssign := []byte{0x01, 4, 10, 0, 0, 1, 24}
	if _, err := decodeAddressAssign(bytes.NewReader(badAssign)); err == nil {
		t.Fatal("expected error for ADDRESS_ASSIGN with non-zero host bits")
	}

	routes := []ipAddressRange{
		{Start: netip.MustParseAddr("198.51.100.0"), End: netip.MustParseAddr("198.51.100.255"), IPProtocol: 0},
		{Start: netip.MustParseAddr("2001:db8:2::"), End: netip.MustParseAddr("2001:db8:2::ffff"), IPProtocol: 6},
	}
	rawRoutes, err := encodeRouteAdvertisement(routes)
	if err != nil {
		t.Fatalf("encodeRouteAdvertisement: %v", err)
	}
	gotRoutes, err := decodeRouteAdvertisement(bytes.NewReader(rawRoutes))
	if err != nil {
		t.Fatalf("decodeRouteAdvertisement: %v", err)
	}
	if len(gotRoutes) != len(routes) || gotRoutes[0] != routes[0] || gotRoutes[1] != routes[1] {
		t.Fatalf("ROUTE_ADVERTISEMENT round-trip mismatch: got %+v, want %+v", gotRoutes, routes)
	}
	badRoute := []byte{4, 10, 0, 0, 5, 10, 0, 0, 1, 0}
	if _, err := decodeRouteAdvertisement(bytes.NewReader(badRoute)); err == nil {
		t.Fatal("expected error for ROUTE_ADVERTISEMENT with start > end")
	}
}

func newPeerEchoStack(t *testing.T, peerIP4, peerIP6 netip.Addr) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	})
	ep := channel.New(256, connectIPDefaultMTU, "")
	if err := s.CreateNIC(connectIPNICID, ep); err != nil {
		t.Fatalf("peer CreateNIC: %s", err)
	}
	if err := s.AddProtocolAddress(connectIPNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(peerIP4, peerIP4.BitLen()),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("peer AddProtocolAddress v4: %s", err)
	}
	if err := s.AddProtocolAddress(connectIPNICID, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(peerIP6, peerIP6.BitLen()),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("peer AddProtocolAddress v6: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: connectIPNICID},
		{Destination: header.IPv6EmptySubnet, NIC: connectIPNICID},
	})

	startTCPEcho := func(proto tcpip.NetworkProtocolNumber, addr netip.Addr) {
		ln, err := gonet.ListenTCP(s, tcpip.FullAddress{
			NIC:  connectIPNICID,
			Addr: tcpip.AddrFromSlice(addr.AsSlice()),
			Port: 8080,
		}, proto)
		if err != nil {
			t.Fatalf("peer ListenTCP %s: %v", addr, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()
	}
	startTCPEcho(ipv4.ProtocolNumber, peerIP4)
	startTCPEcho(ipv6.ProtocolNumber, peerIP6)

	startUDPEcho := func(proto tcpip.NetworkProtocolNumber, addr netip.Addr) {
		uconn, err := gonet.DialUDP(s, &tcpip.FullAddress{
			NIC:  connectIPNICID,
			Addr: tcpip.AddrFromSlice(addr.AsSlice()),
			Port: 9090,
		}, nil, proto)
		if err != nil {
			t.Fatalf("peer ListenUDP %s: %v", addr, err)
		}
		t.Cleanup(func() { _ = uconn.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				n, raddr, err := uconn.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = uconn.WriteTo(buf[:n], raddr)
			}
		}()
	}
	startUDPEcho(ipv4.ProtocolNumber, peerIP4)
	startUDPEcho(ipv6.ProtocolNumber, peerIP6)
	return s, ep
}

func TestVarintAndCapsuleParser(t *testing.T) {
	values := []uint64{0, 1, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1}
	for _, v := range values {
		enc := quic.AppendVarint(nil, v)
		if len(enc) != quic.VarintLen(v) {
			t.Fatalf("VarintLen(%d) = %d, encoded len = %d", v, quic.VarintLen(v), len(enc))
		}
		got, n, err := quic.ParseVarint(enc)
		if err != nil || got != v || n != len(enc) {
			t.Fatalf("ParseVarint(%d) = (%d, %d, %v)", v, got, n, err)
		}
		gotR, err := quic.ReadVarint(bytes.NewReader(enc))
		if err != nil || gotR != v {
			t.Fatalf("ReadVarint(%d) = (%d, %v)", v, gotR, err)
		}
	}

	var stream bytes.Buffer
	appendCap := func(ct capsuleType, payload []byte) {
		stream.Write(quic.AppendCapsule(nil, ct, payload))
	}
	appendCap(capsuleDatagram, []byte{0x00, 0x45, 0x00})
	appendCap(0x99, []byte("skip-me-partially"))
	appendCap(capsuleAddressAssign, []byte("done"))

	p := quic.NewCapsuleParser(&stream)
	ct, r, err := p.Next()
	if err != nil || ct != capsuleDatagram {
		t.Fatalf("cap 1 = (%d, %v)", ct, err)
	}
	b, _ := io.ReadAll(r)
	if !bytes.Equal(b, []byte{0x00, 0x45, 0x00}) {
		t.Fatalf("cap 1 body = %x", b)
	}

	// Intentionally leave cap 2 unread to verify parser drains before cap 3.
	ct, _, err = p.Next()
	if err != nil || ct != 0x99 {
		t.Fatalf("cap 2 = (%d, %v)", ct, err)
	}

	ct, r, err = p.Next()
	if err != nil || ct != capsuleAddressAssign {
		t.Fatalf("cap 3 = (%d, %v)", ct, err)
	}
	b, _ = io.ReadAll(r)
	if string(b) != "done" {
		t.Fatalf("cap 3 body = %q", b)
	}
	if _, _, err := p.Next(); err != io.EOF {
		t.Fatalf("cap EOF = %v, want io.EOF", err)
	}
}

func TestConnectIPTransportSelection(t *testing.T) {
	epDefault, err := NewConnectIP(ConnectIPConfig{
		Name:    "default-transport",
		Address: "masque.example.com:443",
	})
	if err != nil {
		t.Fatalf("NewConnectIP default: %v", err)
	}
	defer epDefault.Close()

	cip := epDefault.(*ConnectIPEndpoint)
	if ConnectIPHTTP3Supported() {
		if cip.http2 {
			t.Fatal("expected HTTP/3 default when built with -tags quicgo")
		}
	} else {
		if !cip.http2 {
			t.Fatal("expected HTTP/2 default when built without -tags quicgo")
		}
		if _, err := NewConnectIP(ConnectIPConfig{
			Name:    "force-h3-without-quicgo",
			Address: "masque.example.com:443",
			HTTP3:   true,
		}); !errors.Is(err, ErrConnectIPHTTP3NotEnabled) {
			t.Fatalf("NewConnectIP(HTTP3: true) without quicgo err = %v, want ErrConnectIPHTTP3NotEnabled", err)
		}
	}

	epH2, err := NewConnectIP(ConnectIPConfig{
		Name:    "explicit-h2",
		Address: "masque.example.com:443",
		HTTP2:   true,
	})
	if err != nil {
		t.Fatalf("NewConnectIP(HTTP2: true): %v", err)
	}
	defer epH2.Close()
	if !epH2.(*ConnectIPEndpoint).http2 {
		t.Fatal("expected HTTP/2 when HTTP2: true is set")
	}
}

func TestConnectIPDatagramTooLargeInjectsICMP(t *testing.T) {
	cs, err := newConnectIPStack(connectIPDefaultMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	orig4 := make([]byte, header.IPv4MinimumSize+16)
	orig4[0] = 0x45
	binary.BigEndian.PutUint16(orig4[2:4], uint16(len(orig4)))
	orig4[8] = 64
	orig4[9] = uint8(header.TCPProtocolNumber)
	copy(orig4[12:16], netip.MustParseAddr("10.200.0.2").AsSlice())
	copy(orig4[16:20], netip.MustParseAddr("198.51.100.10").AsSlice())
	cs.injectPacketTooBig(4, orig4, 1200)

	orig6 := make([]byte, header.IPv6MinimumSize+16)
	orig6[0] = 0x60
	binary.BigEndian.PutUint16(orig6[4:6], 16)
	orig6[6] = uint8(header.TCPProtocolNumber)
	orig6[7] = 64
	copy(orig6[8:24], netip.MustParseAddr("2001:db8:1::2").AsSlice())
	copy(orig6[24:40], netip.MustParseAddr("2001:db8:2::10").AsSlice())
	cs.injectPacketTooBig(6, orig6, 1280)

	if err := cs.SetAssignedPrefixes([]netip.Prefix{netip.MustParsePrefix("10.200.0.2/32")}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.DialTCP(context.Background(), netip.MustParseAddrPort("[2001:db8:2::10]:80")); err == nil {
		t.Fatal("expected error when dialing IPv6 without assigned IPv6 address")
	}
}

func TestParseClientPrivateKeyAndRequestURI(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	sec1DER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})

	for name, raw := range map[string]string{
		"base64_sec1":     base64.StdEncoding.EncodeToString(sec1DER),
		"raw_base64_sec1": base64.RawStdEncoding.EncodeToString(sec1DER),
		"base64_pkcs8":    base64.StdEncoding.EncodeToString(pkcs8DER),
		"pem_ec":          string(pemBytes),
	} {
		signer, err := parseClientPrivateKey(raw)
		if err != nil {
			t.Fatalf("parseClientPrivateKey(%s): %v", name, err)
		}
		if signer == nil || !key.PublicKey.Equal(signer.Public()) {
			t.Fatalf("parseClientPrivateKey(%s) public key mismatch", name)
		}
	}

	if _, err := parseClientPrivateKey("not-valid-base64!!!"); err == nil {
		t.Fatal("expected error for invalid private_key")
	}

	u, err := parseConnectIPRequestURI("https://tunnel.example.net")
	if err != nil {
		t.Fatalf("parseConnectIPRequestURI: %v", err)
	}
	if u.Host != "tunnel.example.net" || u.Path != "/" {
		t.Fatalf("got host=%q path=%q, want tunnel.example.net /", u.Host, u.Path)
	}
}

type testConnectIPHTTP2Server struct {
	t            *testing.T
	tlsCfg       *tls.Config
	peerStack    *stack.Stack
	peerEp       *channel.Endpoint
	peerIP4      netip.Addr
	peerIP6      netip.Addr
	assign4      netip.Prefix
	assign6      netip.Prefix
	requireAuth  string
	staticMode   bool
	omitCapsule  bool
	connectCount atomic.Int32

	mu            sync.Mutex
	activeConns   []net.Conn
	clientReqs    []requestedAddress
	clientRoutes  []ipAddressRange
	gotSNI        string
	gotAuthority  string
	gotPath       string
	gotClientCert *x509.Certificate
}

func startTestConnectIPHTTP2Server(t *testing.T, configure func(*testConnectIPHTTP2Server)) *testConnectIPHTTP2Server {
	t.Helper()
	peerIP4 := netip.MustParseAddr("198.51.100.10")
	peerIP6 := netip.MustParseAddr("2001:db8:2::10")
	peerStack, peerEp := newPeerEchoStack(t, peerIP4, peerIP6)

	cert := newTestCert(t, "masque.example.com")
	ts := &testConnectIPHTTP2Server{
		t:         t,
		peerStack: peerStack,
		peerEp:    peerEp,
		peerIP4:   peerIP4,
		peerIP6:   peerIP6,
		assign4:   netip.MustParsePrefix("10.200.0.2/32"),
		assign6:   netip.MustParsePrefix("2001:db8:1::2/128"),
	}
	ts.tlsCfg = &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{http2.NextProtoTLS},
	}
	if configure != nil {
		configure(ts)
	}

	t.Cleanup(func() {
		ts.mu.Lock()
		conns := append([]net.Conn(nil), ts.activeConns...)
		ts.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		peerStack.Close()
		peerEp.Close()
		peerStack.Wait()
	})
	return ts
}

func (ts *testConnectIPHTTP2Server) serveConn(tc *tls.Conn) {
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		return
	}
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(tc, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}

	fr := http2.NewFramer(tc, tc)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)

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
		for len(p) > 0 {
			n := min(len(p), 16384)
			if err := fr.WriteData(streamID, false, p[:n]); err != nil {
				return err
			}
			p = p[n:]
		}
		return nil
	}

	// Advertise RFC 8441 SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 and a generous initial window.
	writeMu.Lock()
	err := fr.WriteSettings(
		http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 4 << 20},
	)
	if err == nil {
		err = fr.WriteWindowUpdate(0, (4<<20)-65535)
	}
	writeMu.Unlock()
	if err != nil {
		return
	}

	// Wait for client's CONNECT-IP HEADERS frame.
	var (
		streamID uint32
		reqHdrs  = make(map[string]string)
	)
	for streamID == 0 {
		f, err := fr.ReadFrame()
		if err != nil {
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
			streamID = f.StreamID
			for _, hf := range f.Fields {
				reqHdrs[hf.Name] = hf.Value
			}
		}
	}

	if reqHdrs[":method"] != http.MethodConnect || reqHdrs[":protocol"] != connectIPProtocol {
		_ = writeHeaders(streamID, true, hpack.HeaderField{Name: ":status", Value: "405"})
		return
	}
	if ts.requireAuth != "" && reqHdrs["proxy-authorization"] != ts.requireAuth {
		_ = writeHeaders(streamID, true, hpack.HeaderField{Name: ":status", Value: "407"})
		return
	}

	cs := tc.ConnectionState()
	ts.mu.Lock()
	ts.gotAuthority = reqHdrs[":authority"]
	ts.gotPath = reqHdrs[":path"]
	ts.gotSNI = cs.ServerName
	if len(cs.PeerCertificates) > 0 {
		ts.gotClientCert = cs.PeerCertificates[0]
	}
	ts.mu.Unlock()
	ts.connectCount.Add(1)

	respFields := []hpack.HeaderField{{Name: ":status", Value: "200"}}
	if !ts.omitCapsule {
		respFields = append(respFields, hpack.HeaderField{Name: "capsule-protocol", Value: "?1"})
	}
	if err := writeHeaders(streamID, false, respFields...); err != nil {
		return
	}

	writeCap := func(ct capsuleType, val []byte) error {
		return writeData(streamID, quic.AppendCapsule(nil, ct, val))
	}

	if !ts.staticMode {
		assignPayload, err := encodeAddressAssign([]assignedAddress{
			{RequestID: 1, Prefix: ts.assign4},
			{RequestID: 2, Prefix: ts.assign6},
		})
		if err != nil || writeCap(capsuleAddressAssign, assignPayload) != nil {
			return
		}
		routePayload, err := encodeRouteAdvertisement([]ipAddressRange{
			{Start: netip.MustParseAddr("0.0.0.0"), End: netip.MustParseAddr("255.255.255.255"), IPProtocol: 0},
			{Start: netip.MustParseAddr("::"), End: netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), IPProtocol: 0},
		})
		if err != nil || writeCap(capsuleRouteAdvertisement, routePayload) != nil {
			return
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bodyPipe := newH2StreamPipe()

	// Forward peerStack outbound packets as RFC 9297 DATAGRAM capsules.
	go func() {
		for ctx.Err() == nil {
			pkt := ts.peerEp.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			dgram := quic.AppendVarint(nil, ipDatagramContextID)
			dgram = append(dgram, view.AsSlice()...)
			view.Release()
			pkt.DecRef()
			if err := writeCap(capsuleDatagram, dgram); err != nil {
				cancel()
				return
			}
		}
	}()

	// Parse client capsules from bodyPipe.
	go func() {
		parser := quic.NewCapsuleParser(bodyPipe)
		for {
			ct, cr, err := parser.Next()
			if err != nil {
				return
			}
			switch ct {
			case capsuleDatagram:
				dgram, err := io.ReadAll(cr)
				if err != nil {
					return
				}
				cid, n, err := quic.ParseVarint(dgram)
				if err != nil || cid != ipDatagramContextID {
					continue
				}
				raw := dgram[n:]
				ver, _, _, _, ok := parseRawIPHeader(raw)
				if !ok {
					continue
				}
				var proto tcpip.NetworkProtocolNumber
				if ver == 4 {
					proto = ipv4.ProtocolNumber
				} else {
					proto = ipv6.ProtocolNumber
				}
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
				ts.peerEp.InjectInbound(proto, pkt)
				pkt.DecRef()
			case capsuleAddressRequest:
				reqs, err := decodeAddressRequest(cr)
				if err == nil {
					ts.mu.Lock()
					ts.clientReqs = append(ts.clientReqs, reqs...)
					ts.mu.Unlock()
				}
			case capsuleRouteAdvertisement:
				routes, err := decodeRouteAdvertisement(cr)
				if err == nil {
					ts.mu.Lock()
					ts.clientRoutes = append(ts.clientRoutes, routes...)
					ts.mu.Unlock()
				}
			default:
				_, _ = io.Copy(io.Discard, cr)
			}
		}
	}()

	for {
		f, err := fr.ReadFrame()
		if err != nil {
			bodyPipe.closeWithError(err)
			return
		}
		switch f := f.(type) {
		case *http2.DataFrame:
			if f.StreamID == streamID {
				data := f.Data()
				if len(data) > 0 {
					_ = bodyPipe.push(data)
					writeMu.Lock()
					_ = fr.WriteWindowUpdate(0, uint32(len(data)))
					_ = fr.WriteWindowUpdate(streamID, uint32(len(data)))
					writeMu.Unlock()
				}
				if f.StreamEnded() {
					bodyPipe.closeWithError(io.EOF)
					return
				}
			}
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
		case *http2.RSTStreamFrame:
			if f.StreamID == streamID {
				bodyPipe.closeWithError(io.EOF)
				return
			}
		case *http2.GoAwayFrame:
			bodyPipe.closeWithError(io.EOF)
			return
		}
	}
}

type memStreamEnd struct {
	r    *memRing
	w    *memRing
	addr net.Addr
}

type memRing struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newMemRing() *memRing {
	r := &memRing{}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *memRing) Read(p []byte) (int, error) {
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

func (r *memRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, net.ErrClosed
	}
	n, err := r.buf.Write(p)
	r.cond.Broadcast()
	return n, err
}

func (r *memRing) Close() {
	r.mu.Lock()
	r.closed = true
	r.cond.Broadcast()
	r.mu.Unlock()
}

func newMemStreamPair() (net.Conn, net.Conn) {
	a2b := newMemRing()
	b2a := newMemRing()
	cAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
	sAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	return &memStreamEnd{r: b2a, w: a2b, addr: cAddr}, &memStreamEnd{r: a2b, w: b2a, addr: sAddr}
}

func (e *memStreamEnd) Read(p []byte) (int, error)  { return e.r.Read(p) }
func (e *memStreamEnd) Write(p []byte) (int, error) { return e.w.Write(p) }
func (e *memStreamEnd) Close() error {
	e.r.Close()
	e.w.Close()
	return nil
}
func (e *memStreamEnd) LocalAddr() net.Addr              { return e.addr }
func (e *memStreamEnd) RemoteAddr() net.Addr             { return e.addr }
func (e *memStreamEnd) SetDeadline(time.Time) error      { return nil }
func (e *memStreamEnd) SetReadDeadline(time.Time) error  { return nil }
func (e *memStreamEnd) SetWriteDeadline(time.Time) error { return nil }

func (ts *testConnectIPHTTP2Server) openStreamConn(_ context.Context, _ string, _ int, _ OuterTCPConfig) (net.Conn, error) {
	cPipe, sPipe := newMemStreamPair()
	ts.mu.Lock()
	ts.activeConns = append(ts.activeConns, sPipe)
	ts.mu.Unlock()

	go func() {
		ts.serveConn(tls.Server(sPipe, ts.tlsCfg.Clone()))
	}()
	return cPipe, nil
}

func TestConnectIPHTTP2EndToEndDualStackTCPAndUDP(t *testing.T) {
	ts := startTestConnectIPHTTP2Server(t, func(s *testConnectIPHTTP2Server) {
		s.requireAuth = "Basic YWxpY2U6c2VjcmV0"
	})

	ep, err := NewConnectIP(ConnectIPConfig{
		Name:           "connect-ip-h2",
		Address:        "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/",
		Authorization:  "Basic YWxpY2U6c2VjcmV0",
		Insecure:       true,
		HTTP2:          true,
		IPv4:           true,
		IPv6:           true,
		OpenStreamConn: ts.openStreamConn,
	})
	if err != nil {
		t.Fatalf("NewConnectIP(h2): %v", err)
	}
	defer ep.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// IPv4 TCP echo over HTTP/2 DATAGRAM capsules.
	c4, err := ep.DialTCP(ctx, netip.AddrPortFrom(ts.peerIP4, 8080))
	if err != nil {
		t.Fatalf("H2 DialTCP IPv4: %v", err)
	}
	if _, err := c4.Write([]byte("h2-tcp4")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("h2-tcp4"))
	if _, err := io.ReadFull(c4, got); err != nil || string(got) != "h2-tcp4" {
		t.Fatalf("H2 TCP4 echo = (%q, %v)", got, err)
	}
	_ = c4.Close()

	// IPv6 TCP echo over HTTP/2 DATAGRAM capsules.
	c6, err := ep.DialTCP(ctx, netip.AddrPortFrom(ts.peerIP6, 8080))
	if err != nil {
		t.Fatalf("H2 DialTCP IPv6: %v", err)
	}
	if _, err := c6.Write([]byte("h2-tcp6")); err != nil {
		t.Fatal(err)
	}
	got6 := make([]byte, len("h2-tcp6"))
	if _, err := io.ReadFull(c6, got6); err != nil || string(got6) != "h2-tcp6" {
		t.Fatalf("H2 TCP6 echo = (%q, %v)", got6, err)
	}
	_ = c6.Close()

	// IPv4 UDP echo over HTTP/2 DATAGRAM capsules.
	u4, err := ep.DialUDP(netip.AddrPortFrom(ts.peerIP4, 9090))
	if err != nil {
		t.Fatalf("H2 DialUDP IPv4: %v", err)
	}
	_ = u4.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := u4.Write([]byte("h2-udp4")); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 64)
	n, err := u4.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "h2-udp4" {
		t.Fatalf("H2 UDP4 echo = (%q, %v)", ubuf[:n], err)
	}
	_ = u4.Close()

	// IPv6 UDP echo over HTTP/2 DATAGRAM capsules.
	u6, err := ep.DialUDP(netip.AddrPortFrom(ts.peerIP6, 9090))
	if err != nil {
		t.Fatalf("H2 DialUDP IPv6: %v", err)
	}
	_ = u6.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := u6.Write([]byte("h2-udp6")); err != nil {
		t.Fatal(err)
	}
	n, err = u6.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "h2-udp6" {
		t.Fatalf("H2 UDP6 echo = (%q, %v)", ubuf[:n], err)
	}
	_ = u6.Close()

	// Drop the server-side HTTP/2 connection and verify automatic reconnect.
	ts.mu.Lock()
	if len(ts.activeConns) > 0 {
		_ = ts.activeConns[0].Close()
	}
	ts.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !ep.LocalAddr().IsValid() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	cReconnect, err := ep.DialTCP(ctx, netip.AddrPortFrom(ts.peerIP4, 8080))
	if err != nil {
		t.Fatalf("H2 DialTCP after reconnect: %v", err)
	}
	if _, err := cReconnect.Write([]byte("h2-reconn")); err != nil {
		t.Fatal(err)
	}
	gotReconn := make([]byte, len("h2-reconn"))
	if _, err := io.ReadFull(cReconnect, gotReconn); err != nil || string(gotReconn) != "h2-reconn" {
		t.Fatalf("H2 reconnect echo = (%q, %v)", gotReconn, err)
	}
	_ = cReconnect.Close()

	if ts.connectCount.Load() < 2 {
		t.Fatalf("expected >=2 H2 CONNECT-IP sessions after drop, got %d", ts.connectCount.Load())
	}
}

func TestConnectIPHTTP2StaticModeWithMTLSAndCustomURI(t *testing.T) {
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}

	srvCert := newTestCert(t, "proxy.example.com")
	srvLeaf, err := x509.ParseCertificate(srvCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	srvPubDER, err := x509.MarshalPKIXPublicKey(srvLeaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	srvPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: srvPubDER}))

	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongPubDER, err := x509.MarshalPKIXPublicKey(&wrongKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	ts := startTestConnectIPHTTP2Server(t, func(s *testConnectIPHTTP2Server) {
		s.staticMode = true
		s.omitCapsule = true
		s.tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{srvCert},
			ClientAuth:   tls.RequireAnyClientCert,
			NextProtos:   []string{http2.NextProtoTLS},
		}
	})

	// Mismatched public_key must fail without insecure.
	badPin, err := NewConnectIP(ConnectIPConfig{
		Name:           "static-h2-bad-pin",
		Address:        "proxy.example.com:443",
		HTTP2:          true,
		IPv4:           true,
		Timeout:        2 * time.Second,
		OpenStreamConn: ts.openStreamConn,
		PrivateKey:     base64.StdEncoding.EncodeToString(clientDER),
		PublicKey:      base64.StdEncoding.EncodeToString(wrongPubDER),
		Settings: &tunnel.Settings{
			URI:     "https://tunnel.example.net",
			IP4Addr: "172.16.0.2/32",
		},
	})
	if err != nil {
		t.Fatalf("NewConnectIP bad pin: %v", err)
	}
	badCtx, badCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, badErr := badPin.DialTCP(badCtx, netip.AddrPortFrom(ts.peerIP4, 8080))
	badCancel()
	_ = badPin.Close()
	if badErr == nil {
		t.Fatal("expected HTTP/2 TLS handshake failure with mismatched public_key")
	}

	// Matching public_key + mTLS + custom URI + static addresses succeeds without insecure.
	ep, err := NewConnectIP(ConnectIPConfig{
		Name:           "static-h2",
		Address:        "proxy.example.com:443",
		HTTP2:          true,
		IPv4:           true,
		IPv6:           true,
		OpenStreamConn: ts.openStreamConn,
		PrivateKey:     base64.StdEncoding.EncodeToString(clientDER),
		PublicKey:      srvPubPEM,
		Settings: &tunnel.Settings{
			URI:     "https://tunnel.example.net",
			IP4Addr: "172.16.0.2/32",
			IP6Addr: "2001:db8:1::2/128",
		},
	})
	if err != nil {
		t.Fatalf("NewConnectIP static-h2: %v", err)
	}
	defer ep.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ep.DialTCP(ctx, netip.AddrPortFrom(ts.peerIP4, 8080))
	if err != nil {
		t.Fatalf("static-h2 DialTCP: %v", err)
	}
	if _, err := c.Write([]byte("static-h2-ok")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("static-h2-ok"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "static-h2-ok" {
		t.Fatalf("static-h2 echo = (%q, %v)", got, err)
	}
	_ = c.Close()

	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.gotSNI != "proxy.example.com" {
		t.Fatalf("H2 TLS SNI = %q, want proxy.example.com", ts.gotSNI)
	}
	if ts.gotAuthority != "tunnel.example.net" || ts.gotPath != "/" {
		t.Fatalf("H2 CONNECT-IP request = (%q, %q), want (tunnel.example.net, /)", ts.gotAuthority, ts.gotPath)
	}
	if ts.gotClientCert == nil || !clientKey.PublicKey.Equal(ts.gotClientCert.PublicKey) {
		t.Fatal("H2 server did not receive mTLS client certificate matching private_key")
	}
}

func TestConnectIPHTTP2RejectsNoExtendedConnect(t *testing.T) {
	srvCert := newTestCert(t, "masque.example.com")
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		NextProtos:   []string{http2.NextProtoTLS},
	}

	ep, err := NewConnectIP(ConnectIPConfig{
		Name:     "h2-no-extconnect",
		Address:  "masque.example.com:443",
		Insecure: true,
		HTTP2:    true,
		IPv4:     true,
		Timeout:  2 * time.Second,
		OpenStreamConn: func(context.Context, string, int, OuterTCPConfig) (net.Conn, error) {
			cPipe, sPipe := newMemStreamPair()
			go func() {
				tc := tls.Server(sPipe, srvTLS.Clone())
				defer tc.Close()
				if err := tc.Handshake(); err != nil {
					return
				}
				// Read HTTP/2 client preface and send an initial SETTINGS frame without SETTINGS_ENABLE_CONNECT_PROTOCOL.
				preface := make([]byte, len(http2.ClientPreface))
				if _, err := io.ReadFull(tc, preface); err != nil {
					return
				}
				fr := http2.NewFramer(tc, tc)
				_ = fr.WriteSettings()
				for {
					if _, err := fr.ReadFrame(); err != nil {
						return
					}
				}
			}()
			return cPipe, nil
		},
	})
	if err != nil {
		t.Fatalf("NewConnectIP: %v", err)
	}
	defer ep.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := ep.DialTCP(ctx, netip.MustParseAddrPort("198.51.100.10:8080")); err == nil {
		t.Fatal("expected HTTP/2 CONNECT-IP to fail when server does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL")
	}
}

func TestConnectIPServerNameOverride(t *testing.T) {
	epDefault, err := NewConnectIP(ConnectIPConfig{
		Name:    "default",
		Address: "https://masque.example.com:8443/.well-known/masque/ip/*/*/",
		HTTP2:   true,
	})
	if err != nil {
		t.Fatalf("NewConnectIP default: %v", err)
	}
	defer epDefault.Close()
	if got := epDefault.(*ConnectIPEndpoint).serverName(); got != "masque.example.com" {
		t.Fatalf("expected fallback serverName masque.example.com, got %q", got)
	}

	epOverride, err := NewConnectIP(ConnectIPConfig{
		Name:    "override",
		Address: "https://198.51.100.10:8443/.well-known/masque/ip/*/*/",
		SNI:     "front.example.com",
		HTTP2:   true,
	})
	if err != nil {
		t.Fatalf("NewConnectIP override: %v", err)
	}
	defer epOverride.Close()
	if got := epOverride.(*ConnectIPEndpoint).serverName(); got != "front.example.com" {
		t.Fatalf("expected overridden serverName front.example.com, got %q", got)
	}
}

func TestH2StreamPipeFlowControlBound(t *testing.T) {
	p := newH2StreamPipe()
	chunk := make([]byte, 64<<10)
	for i := range int(h2RecvWindowSize) / len(chunk) {
		if err := p.push(chunk); err != nil {
			t.Fatalf("push #%d failed unexpectedly: %v", i, err)
		}
	}
	var se http2.StreamError
	if err := p.push([]byte("x")); !errors.As(err, &se) || se.Code != http2.ErrCodeFlowControl {
		t.Fatalf("expected ErrCodeFlowControl, got %v", err)
	}
}

func TestConnectIPDecodeEntryLimit(t *testing.T) {
	entries := make([]assignedAddress, maxCapsuleEntries+1)
	for i := range entries {
		entries[i] = assignedAddress{RequestID: uint64(i + 1), Prefix: netip.MustParsePrefix("10.0.0.1/32")}
	}
	encodedAssign, err := encodeAddressAssign(entries)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAddressAssign(bytes.NewReader(encodedAssign)); err == nil {
		t.Fatal("expected decodeAddressAssign to reject > maxCapsuleEntries")
	}

	ranges := make([]ipAddressRange, maxCapsuleEntries+1)
	for i := range ranges {
		ranges[i] = prefixToRange(netip.MustParsePrefix("10.0.0.0/24"), 0)
	}
	encodedRoutes, err := encodeRouteAdvertisement(ranges)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeRouteAdvertisement(bytes.NewReader(encodedRoutes)); err == nil {
		t.Fatal("expected decodeRouteAdvertisement to reject > maxCapsuleEntries")
	}
}

func TestH2ServerRejectsZeroWindowUpdate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var l h2Listener
	defer l.close()
	go l.serve(ln, cert, http.NotFoundHandler())

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	// Stream-level zero WINDOW_UPDATE must yield RST_STREAM(PROTOCOL_ERROR).
	if err := fr.WriteRawFrame(http2.FrameWindowUpdate, 0, 1, []byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	gotRST := false
	for !gotRST {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("expected RST_STREAM(PROTOCOL_ERROR), got err=%v", err)
		}
		if rst, ok := f.(*http2.RSTStreamFrame); ok {
			if rst.StreamID == 1 && rst.ErrCode == http2.ErrCodeProtocol {
				gotRST = true
			}
		}
	}

	// Connection-level zero WINDOW_UPDATE must close the connection.
	if err := fr.WriteRawFrame(http2.FrameWindowUpdate, 0, 0, []byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := fr.ReadFrame(); err != nil {
			return
		}
	}
}

func newTestMasqueCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type pipeAcceptListener struct {
	mu    sync.Mutex
	calls int
	conn  net.Conn
}

func (l *pipeAcceptListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	switch l.calls {
	case 1, 2:
		return nil, errors.New("temporary EMFILE")
	case 3:
		return l.conn, nil
	default:
		return nil, net.ErrClosed
	}
}
func (l *pipeAcceptListener) Close() error   { return nil }
func (l *pipeAcceptListener) Addr() net.Addr { return &net.TCPAddr{} }

type testBufPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newTestBufPipe() *testBufPipe {
	p := &testBufPipe{}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *testBufPipe) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := p.buf.Write(b)
	p.cond.Broadcast()
	return n, err
}

func (p *testBufPipe) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.buf.Len() == 0 && !p.closed {
		p.cond.Wait()
	}
	if p.buf.Len() == 0 {
		return 0, io.EOF
	}
	return p.buf.Read(b)
}

func (p *testBufPipe) Close() error {
	p.mu.Lock()
	p.closed = true
	p.cond.Broadcast()
	p.mu.Unlock()
	return nil
}

type testPipeConn struct {
	r, w *testBufPipe
}

func newTestConnPair() (net.Conn, net.Conn) {
	a, b := newTestBufPipe(), newTestBufPipe()
	return &testPipeConn{r: a, w: b}, &testPipeConn{r: b, w: a}
}

func (c *testPipeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *testPipeConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *testPipeConn) Close() error {
	_ = c.r.Close()
	_ = c.w.Close()
	return nil
}
func (c *testPipeConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *testPipeConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *testPipeConn) SetDeadline(time.Time) error      { return nil }
func (c *testPipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testPipeConn) SetWriteDeadline(time.Time) error { return nil }

func TestH2ListenerRetriesTransientAcceptErrors(t *testing.T) {
	cert := newTestMasqueCert(t)
	clientRaw, serverRaw := newTestConnPair()
	defer clientRaw.Close()

	ln := &pipeAcceptListener{conn: serverRaw}
	var l h2Listener
	defer l.close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.serve(ln, cert, http.NotFoundHandler())
	}()

	_ = clientRaw.SetDeadline(time.Now().Add(2 * time.Second))
	tc := tls.Client(clientRaw, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2"},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake after transient accept errors failed: %v", err)
	}
	if _, err := tc.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(tc, tc)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	// Receiving server SETTINGS proves h2Listener survived transient errors and served conn 3.
	f, err := fr.ReadFrame()
	if err != nil {
		t.Fatalf("expected server SETTINGS frame, got %v", err)
	}
	if _, ok := f.(*http2.SettingsFrame); !ok {
		t.Fatalf("expected SettingsFrame, got %T", f)
	}
	_ = tc.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("h2Listener.serve did not exit on net.ErrClosed")
	}
	ln.mu.Lock()
	calls := ln.calls
	ln.mu.Unlock()
	if calls != 4 {
		t.Fatalf("Accept calls = %d, want 4 (2 transient + 1 conn + 1 closed)", calls)
	}
}

func TestH2ServerStreamWindowOverflowResetsOnlyStream(t *testing.T) {
	cert := newTestMasqueCert(t)
	clientRaw, serverRaw := newTestConnPair()
	defer clientRaw.Close()

	ln := &pipeAcceptListener{conn: serverRaw}
	var l h2Listener
	defer l.close()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		buf := make([]byte, 64)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	})
	go l.serve(ln, cert, handler)

	_ = clientRaw.SetDeadline(time.Now().Add(3 * time.Second))
	tc := tls.Client(clientRaw, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2"},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tc.Close()

	if _, err := tc.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(tc, tc)
	if err := fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20}); err != nil {
		t.Fatal(err)
	}

	writeConnect := func(streamID uint32) {
		t.Helper()
		var buf bytes.Buffer
		enc := hpack.NewEncoder(&buf)
		for _, hf := range []hpack.HeaderField{
			{Name: ":method", Value: http.MethodConnect},
			{Name: ":protocol", Value: "connect-udp"},
			{Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: "localhost"},
			{Name: ":path", Value: "/.well-known/masque/udp/192.0.2.1/53/"},
		} {
			_ = enc.WriteField(hf)
		}
		if err := fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      streamID,
			BlockFragment: buf.Bytes(),
			EndHeaders:    true,
			EndStream:     false,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Drain initial server frames in a reader goroutine so net.Pipe never deadlocks.
	rstCh := make(chan http2.RSTStreamFrame, 4)
	dataCh := make(chan []byte, 4)
	headersSeen := make(chan uint32, 4)
	errCh := make(chan error, 1)
	go func() {
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				errCh <- err
				return
			}
			switch f := f.(type) {
			case *http2.HeadersFrame:
				headersSeen <- f.StreamID
			case *http2.RSTStreamFrame:
				rstCh <- *f
			case *http2.DataFrame:
				dataCh <- bytes.Clone(f.Data())
			}
		}
	}()

	writeConnect(1)
	writeConnect(3)

	seen := map[uint32]bool{}
	for len(seen) < 2 {
		select {
		case id := <-headersSeen:
			seen[id] = true
		case err := <-errCh:
			t.Fatalf("connection closed before both streams opened: %v", err)
		}
	}

	// Overflow stream 1 send window (> 2^31-1) -> must RST only stream 1.
	if err := fr.WriteWindowUpdate(1, h2MaxWindow); err != nil {
		t.Fatal(err)
	}
	select {
	case rst := <-rstCh:
		if rst.StreamID != 1 || rst.ErrCode != http2.ErrCodeFlowControl {
			t.Fatalf("got RST stream=%d code=%v, want stream=1 code=FLOW_CONTROL_ERROR", rst.StreamID, rst.ErrCode)
		}
	case err := <-errCh:
		t.Fatalf("connection closed instead of resetting stream 1: %v", err)
	}

	// Stream 3 must remain alive and echo data on the same connection.
	const wantEcho = "still-alive"
	if err := fr.WriteData(3, false, []byte(wantEcho)); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-dataCh:
		if string(got) != wantEcho {
			t.Fatalf("stream 3 echoed %q, want %q", got, wantEcho)
		}
	case err := <-errCh:
		t.Fatalf("stream 3 failed after stream 1 overflow: %v", err)
	}
}

func TestConnectIPHTTP2HonorsPeerHeaderTableSizeZeroAndSensitiveAuth(t *testing.T) {
	const wantAuth = "Basic dXNlcjpwYXNz"
	clientConn, serverConn := newTestConnPair()
	defer clientConn.Close()
	defer serverConn.Close()

	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))

	serverErr := make(chan error, 1)
	go func() {
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(serverConn, preface); err != nil {
			serverErr <- err
			return
		}
		fr := http2.NewFramer(serverConn, serverConn)
		// Decoder initialized with max dynamic table size 0 rejects dynamic table insertions.
		fr.ReadMetaHeaders = hpack.NewDecoder(0, nil)
		if err := fr.WriteSettings(
			http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1},
			http2.Setting{ID: http2.SettingHeaderTableSize, Val: 0},
		); err != nil {
			serverErr <- err
			return
		}
		var sawAuth, authSensitive bool
		for !sawAuth {
			f, err := fr.ReadFrame()
			if err != nil {
				serverErr <- err
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					if err := fr.WriteSettingsAck(); err != nil {
						serverErr <- err
						return
					}
				}
			case *http2.MetaHeadersFrame:
				for _, hf := range f.Fields {
					if hf.Name == "proxy-authorization" {
						sawAuth = true
						authSensitive = hf.Sensitive
						if hf.Value != wantAuth {
							serverErr <- errors.New("proxy-authorization value mismatch")
							return
						}
					}
				}
				var hdr bytes.Buffer
				enc := hpack.NewEncoder(&hdr)
				_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200", Sensitive: true})
				_ = enc.WriteField(hpack.HeaderField{Name: "capsule-protocol", Value: "?1", Sensitive: true})
				if err := fr.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      f.StreamID,
					BlockFragment: hdr.Bytes(),
					EndHeaders:    true,
					EndStream:     false,
				}); err != nil {
					serverErr <- err
					return
				}
			}
		}
		if !authSensitive {
			serverErr <- errors.New("proxy-authorization was not marked HPACK Sensitive")
			return
		}
		serverErr <- nil
	}()

	targetURL, _, _, err := parseConnectIPURI("https://proxy.example.com/.well-known/masque/ip/")
	if err != nil {
		t.Fatal(err)
	}
	st, resp, err := openH2ConnectIPStream(context.Background(), clientConn, clientConn, targetURL, wantAuth, 0, 0)
	if err != nil {
		t.Fatalf("openH2ConnectIPStream failed: %v", err)
	}
	defer st.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server check failed: %v", err)
	}
}
