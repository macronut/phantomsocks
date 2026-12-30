package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestGetQName(t *testing.T) {
	request := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	name, qtype, end := GetQName(request)
	if name != "www.example.com" || qtype != 1 || end != len(request) {
		t.Fatalf("got %q, %d, %d", name, qtype, end)
	}
	for n := range request {
		if name, _, _ := GetQName(request[:n]); name != "" {
			t.Fatalf("accepted truncated request of length %d", n)
		}
	}
	for _, name := range []string{strings.Repeat("a", 63) + ".example", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)} {
		request := PackRequest(name, 28, 123, "", 0)
		got, kind, end := GetQName(request)
		if got != name || kind != 28 || end != len(request) {
			t.Fatalf("valid boundary name rejected: %q", name)
		}
	}
	bad := append([]byte(nil), request...)
	bad[12] = 64
	if name, _, _ := GetQName(bad); name != "" {
		t.Fatal("accepted oversized label")
	}
}

func TestDNSResponseAddresses(t *testing.T) {
	for _, tt := range []struct {
		name string
		kind uint16
		ip   net.IP
	}{
		{"ipv4", 1, net.ParseIP("192.0.2.1").To4()},
		{"ipv6", 28, net.ParseIP("2001:db8::1")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request := PackRequest("example.com", tt.kind, 123, "", 0)
			records := new(Records)
			addr, _ := netip.AddrFromSlice(tt.ip)
			hint := &RecordAddresses{Addresses: []netip.Addr{addr.Unmap()}}
			if tt.kind == 1 {
				records.IPv4Hint = hint
			} else {
				records.IPv6Hint = hint
			}
			response := records.BuildResponse(request, int(tt.kind), 60)
			if binary.BigEndian.Uint16(response[:2]) != 123 || binary.BigEndian.Uint16(response[6:8]) != 1 {
				t.Fatalf("bad DNS header: %x", response[:12])
			}
			answer := response[len(request):]
			if binary.BigEndian.Uint16(answer[2:4]) != tt.kind || binary.BigEndian.Uint32(answer[6:10]) != 60 || !bytes.Equal(answer[12:], tt.ip) {
				t.Fatalf("bad answer: %x", answer)
			}
			parsed := new(Records)
			parsed.GetAnswers(response, ServerOptions{})
			got := parsed.IPv4Hint
			if tt.kind == 28 {
				got = parsed.IPv6Hint
			}
			if got == nil || len(got.Addresses) != 1 || got.Addresses[0] != addr.Unmap() {
				t.Fatalf("address not parsed: %+v", got)
			}
		})
	}
}

func TestDNSFakeIPAndNegativeResponses(t *testing.T) {
	origPrefix := VirtualAddrPrefix
	t.Cleanup(func() { _ = SetVirtualAddrPrefix(origPrefix.String()) })

	request := PackRequest("example.com", 1, 123, "", 0)
	response := (&Records{Index: 0x1234}).BuildResponse(request, 1, 60)
	wantFakeIP := FakeIPv4(0x1234)
	if !bytes.Equal(response[len(response)-4:], wantFakeIP[:]) {
		t.Fatalf("bad fake IP: %x (want %x)", response, wantFakeIP)
	}
	if err := SetVirtualAddrPrefix("10.10.0.0/16"); err != nil {
		t.Fatalf("SetVirtualAddrPrefix: %v", err)
	}
	response = (&Records{Index: 0x0102}).BuildResponse(request, 1, 60)
	if !bytes.Equal(response[len(response)-4:], []byte{10, 10, 1, 2}) {
		t.Fatalf("bad custom CIDR fake IP: %x", response)
	}
	if idx, ok := ParseFakeIPIndex(net.IPv4(10, 10, 1, 2)); !ok || idx != 0x0102 {
		t.Fatalf("ParseFakeIPIndex(10.10.1.2) = (%d, %v), want (%d, true)", idx, ok, 0x0102)
	}
	if _, ok := ParseFakeIPIndex(net.IPv4(10, 11, 1, 2)); ok {
		t.Fatal("10.11.1.2 must not match 10.10.0.0/16")
	}
	if err := SetVirtualAddrPrefix("2001:db8::/64"); err == nil {
		t.Fatal("expected error for IPv6 CIDR")
	}
	if err := SetVirtualAddrPrefix("198.18.0.0/32"); err == nil {
		t.Fatal("expected error for /32 CIDR")
	}
	for _, tt := range []struct {
		name  string
		build func([]byte, uint32) []byte
		rcode byte
	}{{"nodata", BuildNodata, 0}, {"nxdomain", BuildNxdomain, 3}} {
		t.Run(tt.name, func(t *testing.T) {
			response := tt.build(request, 60)
			if response[3]&15 != tt.rcode || binary.BigEndian.Uint16(response[6:8]) != 0 || binary.BigEndian.Uint16(response[8:10]) != 1 {
				t.Fatalf("invalid negative response: %x", response)
			}
		})
	}
}

func TestDNSConcurrentResponseAndUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		records := &Records{IPv4Hint: &RecordAddresses{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}}
		request := PackRequest("example.com", 1, 123, "", 0)
		response := records.BuildResponse(request, 1, 60)
		if binary.BigEndian.Uint16(response[6:8]) != 1 || !bytes.Equal(response[len(response)-4:], []byte{192, 0, 2, 1}) {
			t.Fatalf("invalid A response: %x", response)
		}
		var workers sync.WaitGroup
		for range 4 {
			workers.Go(func() {
				for range 10000 {
					records.BuildResponse(request, 1, 60)
				}
			})
		}
		workers.Go(func() {
			for range 10000 {
				records.GetAnswers(make([]byte, 12), ServerOptions{})
			}
		})
		workers.Wait()
	})
}

func TestPackRequestMultiQueryAndECS(t *testing.T) {
	var opts ServerOptions
	opts.ApplyHints("multi-query")
	opts.ECS = "1.2.3.4"
	opts.Compile()

	if opts.Hints&(HintMultiQuery|HintECS) != (HintMultiQuery | HintECS) {
		t.Fatalf("expected HintMultiQuery|HintECS, got %#x", opts.Hints)
	}

	const qtype uint16 = 28 // AAAA
	req := PackRequestWithOptions("example.com", qtype, 0x1234, opts)

	if binary.BigEndian.Uint16(req[4:6]) != 2 {
		t.Fatalf("expected QDCOUNT=2, got %d", binary.BigEndian.Uint16(req[4:6]))
	}
	if binary.BigEndian.Uint16(req[10:12]) != 1 {
		t.Fatalf("expected ARCOUNT=1, got %d", binary.BigEndian.Uint16(req[10:12]))
	}
	// Question 1: forward compression pointer 0xC012 -> offset 18 (Question 2 QNAME).
	if binary.BigEndian.Uint16(req[12:14]) != 0xC012 {
		t.Fatalf("expected forward pointer 0xC012 at offset 12, got %#x", binary.BigEndian.Uint16(req[12:14]))
	}
	if binary.BigEndian.Uint16(req[14:16]) != qtype {
		t.Fatalf("expected Question 1 QType=%d, got %d", qtype, binary.BigEndian.Uint16(req[14:16]))
	}
	// Question 2 starts at offset 18 with uncompressed qname and the same QType as Question 1.
	qname := PackQName("example.com")
	q2NameEnd := 18 + len(qname)
	if !bytes.Equal(req[18:q2NameEnd], qname) {
		t.Fatalf("expected uncompressed qname at offset 18, got %x", req[18:q2NameEnd])
	}
	if binary.BigEndian.Uint16(req[q2NameEnd:q2NameEnd+2]) != qtype {
		t.Fatalf("expected Question 2 QType=%d (matching Question 1), got %d", qtype, binary.BigEndian.Uint16(req[q2NameEnd:q2NameEnd+2]))
	}
	// Pre-encoded ECS record appended immediately after Question 2.
	ecsStart := q2NameEnd + 4
	if !bytes.Equal(req[ecsStart:], opts.ECSRecord) {
		t.Fatalf("expected pre-encoded ECS record %x, got %x", opts.ECSRecord, req[ecsStart:])
	}
}

func TestDNSFilterPDAndBadSubnet(t *testing.T) {
	request := PackRequest("example.com", 1, 42, "", 0)
	src := &Records{IPv4Hint: &RecordAddresses{Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.9")}}}
	response := src.BuildResponse(request, 1, 60)

	opts := ParseOptions("badsubnet=127.0.0.0/8")
	if opts.Hints&HintFilter != HintBadSubnet {
		t.Fatalf("expected HintBadSubnet, got %#x", opts.Hints)
	}

	var parsed Records
	parsed.GetAnswers(response, opts)
	if parsed.IPv4Hint == nil || len(parsed.IPv4Hint.Addresses) != 1 {
		t.Fatalf("expected 1 filtered address, got %+v", parsed.IPv4Hint)
	}
	want := netip.MustParseAddr("192.0.2.9")
	if parsed.IPv4Hint.Addresses[0] != want {
		t.Fatalf("got %v, want %v", parsed.IPv4Hint.Addresses[0], want)
	}

	pdOpts := ParseOptions("pd=2001:db8")
	if pdOpts.Hints&HintPD == 0 {
		t.Fatalf("expected HintPD, got %#x", pdOpts.Hints)
	}
	req6 := PackRequest("example.com", 28, 43, "", 0)
	src6 := &Records{IPv6Hint: &RecordAddresses{Addresses: []netip.Addr{netip.MustParseAddr("::1")}}}
	resp6 := src6.BuildResponse(req6, 28, 60)
	var parsed6 Records
	parsed6.GetAnswers(resp6, pdOpts)
	if parsed6.IPv6Hint == nil || len(parsed6.IPv6Hint.Addresses) != 1 || parsed6.IPv6Hint.Addresses[0] != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("unexpected PD-filtered IPv6 answers: %+v", parsed6.IPv6Hint)
	}
}

func TestGetNameSafetyAndCompression(t *testing.T) {
	// 63-byte label followed by compressed pointer to "example.com".
	label63 := strings.Repeat("a", 63)
	var msg []byte
	msg = append(msg, PackQName("example.com")...) // offset 0
	secondOffset := len(msg)
	msg = append(msg, 63)
	msg = append(msg, label63...)
	msg = append(msg, 0xC0, 0x00) // pointer to offset 0

	name, next := GetName(msg, secondOffset)
	want := label63 + ".example.com"
	if name != want || next != len(msg) {
		t.Fatalf("GetName compressed = (%q, %d), want (%q, %d)", name, next, want, len(msg))
	}

	// Self-referential pointer loop must terminate safely without stack overflow.
	loop := []byte{0xC0, 0x00}
	if name, _ := GetName(loop, 0); name != "" {
		t.Fatalf("expected empty name for pointer loop, got %q", name)
	}

	// Out-of-bounds and truncated inputs must not panic.
	for _, tc := range []struct {
		buf []byte
		off int
	}{
		{nil, 0},
		{[]byte{0xC0}, 0},
		{[]byte{5, 'a', 'b'}, 0},
		{[]byte{1, 'a', 0}, 10},
		{[]byte{1, 'a', 0}, -1},
	} {
		if name, _ := GetName(tc.buf, tc.off); name != "" {
			t.Fatalf("expected empty name for malformed input %x@%d, got %q", tc.buf, tc.off, name)
		}
	}
}

func TestDoHServerNameUsesHostname(t *testing.T) {
	for _, tc := range []struct {
		addr         string
		wantName     string
		wantInsecure bool
		wantALPN     string
		wantDoQAddr  string
	}{
		{"https://dns.example.com/dns-query", "dns.example.com", false, "", ""},
		{"https://dns.example.com:8443/dns-query", "dns.example.com", false, "", ""},
		{"https://1.1.1.1/dns-query?domain=cloudflare-dns.com", "cloudflare-dns.com", false, "", ""},
		{"https://1.1.1.1/dns-query?hint=insecure", "1.1.1.1", true, "", ""},
		{"tls://dns.example.com:853", "dns.example.com", false, "", ""},
		{"tls://1.1.1.1:853?domain=cloudflare-dns.com&hint=insecure", "cloudflare-dns.com", true, "", ""},
		{"quic://dns.example.com", "dns.example.com", false, doqALPN, "dns.example.com:853"},
		{"quic://[2001:db8::53]", "2001:db8::53", false, doqALPN, "[2001:db8::53]:853"},
		{"quic://1.1.1.1:8853?domain=cloudflare-dns.com&hint=insecure", "cloudflare-dns.com", true, doqALPN, "1.1.1.1:8853"},
	} {
		up, err := NewUpstream("test", "", tc.addr)
		if err != nil {
			t.Fatalf("NewUpstream(%q): %v", tc.addr, err)
		}
		tlsConf := up.tlsConfig()
		if tlsConf.ServerName != tc.wantName {
			t.Fatalf("NewUpstream(%q) ServerName = %q, want %q", tc.addr, tlsConf.ServerName, tc.wantName)
		}
		if tlsConf.InsecureSkipVerify != tc.wantInsecure {
			t.Fatalf("NewUpstream(%q) InsecureSkipVerify = %v, want %v", tc.addr, tlsConf.InsecureSkipVerify, tc.wantInsecure)
		}
		if tc.wantALPN != "" {
			if len(tlsConf.NextProtos) != 1 || tlsConf.NextProtos[0] != tc.wantALPN {
				t.Fatalf("NewUpstream(%q) NextProtos = %v, want [%s]", tc.addr, tlsConf.NextProtos, tc.wantALPN)
			}
		}
		if tc.wantDoQAddr != "" && up.doqAddress() != tc.wantDoQAddr {
			t.Fatalf("NewUpstream(%q) doqAddress() = %q, want %q", tc.addr, up.doqAddress(), tc.wantDoQAddr)
		}
		if up.httpClient != nil {
			tr := up.httpClient.Transport.(*http.Transport)
			if tr.TLSClientConfig != tlsConf {
				t.Fatalf("NewUpstream(%q) transport TLSClientConfig mismatch", tc.addr)
			}
		}
	}
}

func TestUpstreamStringRedactsCredentialsAndQuery(t *testing.T) {
	up, err := NewUpstream("doh", "", "https://alice:secret@dns.example.com/dns-query?token=topsecret&ecs=1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	got := up.String()
	if strings.Contains(got, "secret") || strings.Contains(got, "topsecret") {
		t.Fatalf("Upstream.String leaked sensitive data: %q", got)
	}
	want := "https://alice:xxxxx@dns.example.com/dns-query"
	if got != want {
		t.Fatalf("Upstream.String() = %q, want %q", got, want)
	}
}

func TestLookupTFOSendsFrameClosesConnAndRejectsTruncated(t *testing.T) {
	req := PackRequest("example.com", 1, 0x1234, "", 0)
	wantResp := []byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00}

	var gotPayload []byte
	closed := make(chan struct{})
	resp, err := LookupTFO(req, "1.1.1.1:53", func(addr *net.TCPAddr, payload []byte) (net.Conn, error) {
		gotPayload = append([]byte(nil), payload...)
		client, server := net.Pipe()
		go func() {
			defer close(closed)
			defer server.Close()
			frame := make([]byte, 2+len(wantResp))
			binary.BigEndian.PutUint16(frame[:2], uint16(len(wantResp)))
			copy(frame[2:], wantResp)
			_, _ = server.Write(frame)
			// Wait until LookupTFO closes the client side.
			var buf [1]byte
			_, _ = server.Read(buf[:])
		}()
		return client, nil
	})
	if err != nil {
		t.Fatalf("LookupTFO failed: %v", err)
	}
	if !bytes.Equal(resp, wantResp) {
		t.Fatalf("LookupTFO response = %x, want %x", resp, wantResp)
	}
	if len(gotPayload) != len(req)+2 || int(binary.BigEndian.Uint16(gotPayload[:2])) != len(req) || !bytes.Equal(gotPayload[2:], req) {
		t.Fatalf("unexpected framed TFO payload: %x", gotPayload)
	}
	<-closed

	// Truncated (<2 byte) response must return an error, not (nil, nil).
	_, err = LookupTFO(req, "1.1.1.1:53", func(addr *net.TCPAddr, payload []byte) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			_, _ = server.Write([]byte{0x00})
			server.Close()
		}()
		return client, nil
	})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated LookupTFO err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func FuzzGetQName(f *testing.F) {
	f.Add(PackRequest("example.com", 1, 123, "", 0))
	f.Add([]byte{})
	f.Add(make([]byte, 12))
	f.Fuzz(func(t *testing.T, data []byte) {
		name, _, end := GetQName(data)
		if name != "" && (end < 17 || end > len(data) || len(name) > 253) {
			t.Fatalf("invalid parsed bounds: %q, %d", name, end)
		}
	})
}

func TestFakeIPTTLExpirationAndReuse(t *testing.T) {
	origPrefix := VirtualAddrPrefix
	origCache := Cache
	liesLock.Lock()
	origLies := lies
	origNext := liesNext
	lies = []Lie{{Name: "phantom.socks"}}
	liesNext = 0
	liesLock.Unlock()
	CacheMutex.Lock()
	Cache = make(map[string]*Records)
	CacheMutex.Unlock()
	t.Cleanup(func() {
		_ = SetVirtualAddrPrefix(origPrefix.String())
		CacheMutex.Lock()
		Cache = origCache
		CacheMutex.Unlock()
		liesLock.Lock()
		lies = origLies
		liesNext = origNext
		liesLock.Unlock()
	})

	if err := SetVirtualAddrPrefix("198.18.0.0/30"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()

	// Pinned slot (TTL=0) + dynamic slot (TTL=600) fill the pool.
	idxPinned := AddLie("pinned.example", "outPin")
	idxDyn := AddLieWithTTL("a.example", "outA", FakeIPTTL)
	if idxPinned == 0 || idxDyn == 0 || idxPinned == idxDyn {
		t.Fatalf("unexpected initial indices: pinned=%d dyn=%d", idxPinned, idxDyn)
	}

	// While both slots are active/unexpired, allocation must refuse to hijack them.
	if got := AddLieWithTTL("overflow.example", "outOverflow", FakeIPTTL); got != 0 {
		t.Fatalf("expected 0 when all slots are unexpired or pinned, got %d", got)
	}

	// Mark dynamic slot's DNS TTL as expired -> it must be recycled; pinned slot must remain intact.
	liesLock.Lock()
	lies[idxDyn].Expires = now - 1
	liesLock.Unlock()

	if MatchLie(idxDyn, "a.example", now) {
		t.Fatal("expired FakeIP slot must report invalid")
	}
	if !MatchLie(idxPinned, "pinned.example", now) {
		t.Fatal("pinned FakeIP slot must remain valid")
	}

	idxReused := AddLieWithTTL("b.example", "outB", FakeIPTTL)
	if idxReused != idxDyn {
		t.Fatalf("expected expired slot %d to be reused, got %d", idxDyn, idxReused)
	}
	if !MatchLie(idxReused, "b.example", now) {
		t.Fatal("reused slot should be valid for b.example")
	}
	if MatchLie(idxReused, "a.example", now) {
		t.Fatal("reused slot must not be valid for old domain a.example")
	}

	// Verify evictCacheLocked removes expired dynamic FakeIP cache entry while preserving pinned entry.
	CacheMutex.Lock()
	Cache["old.example"] = &Records{Index: idxReused}
	Cache["pinned.example"] = &Records{Index: idxPinned}
	evictCacheLocked(now)
	_, hasOld := Cache["old.example"]
	_, hasPinned := Cache["pinned.example"]
	CacheMutex.Unlock()
	if hasOld {
		t.Fatal("expected stale FakeIP cache entry to be evicted")
	}
	if !hasPinned {
		t.Fatal("expected pinned FakeIP cache entry to be preserved")
	}
}

func TestParseFakeIPIndexIPv6Prefixes(t *testing.T) {
	for _, nonFake := range []string{"::1", "::", "64:ff9b::1.1.1.1", "2001:db8::1"} {
		ip := net.ParseIP(nonFake)
		if idx, ok := ParseFakeIPIndex(ip); ok {
			t.Fatalf("ParseFakeIPIndex(%s) = (%d, true), want false", nonFake, idx)
		}
	}

	ip := net.ParseIP("fd00:fabe::5")
	if idx, ok := ParseFakeIPIndex(ip); !ok || idx != 5 {
		t.Fatalf("ParseFakeIPIndex(%s) = (%d, %v), want (5, true)", ip, idx, ok)
	}
}

func TestReadDoHResponseValidation(t *testing.T) {
	respErr := &http.Response{
		StatusCode: http.StatusBadGateway,
		Status:     "502 Bad Gateway",
		Body:       io.NopCloser(strings.NewReader("<html>error</html>")),
	}
	if _, err := readDoHResponse(respErr); err == nil {
		t.Fatal("expected error for HTTP 502 DoH response")
	}

	respTooBig := &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Body:       io.NopCloser(strings.NewReader(strings.Repeat("x", 0xFFFF+10))),
	}
	if _, err := readDoHResponse(respTooBig); err == nil {
		t.Fatal("expected error for oversized DoH response")
	}

	respOK := &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Body:       io.NopCloser(strings.NewReader("ok")),
	}
	got, err := readDoHResponse(respOK)
	if err != nil || string(got) != "ok" {
		t.Fatalf("readDoHResponse OK = (%q, %v), want (\"ok\", nil)", got, err)
	}
}

func TestLookupTCPLargeFragmentedAndUDPBounds(t *testing.T) {
	wantResp := bytes.Repeat([]byte{0xab}, 2048)
	binary.BigEndian.PutUint16(wantResp[:2], 0x1234)

	dialFn := func(_ string, payload []byte) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			frame := make([]byte, 2+len(wantResp))
			binary.BigEndian.PutUint16(frame[:2], uint16(len(wantResp)))
			copy(frame[2:], wantResp)
			// Drip the first 3 bytes individually to exercise fragmented TCP framing.
			_, _ = s.Write(frame[:1])
			_, _ = s.Write(frame[1:3])
			_, _ = s.Write(frame[3:])
		}()
		return c, nil
	}

	req := PackRequest("large.example", 1, 0x1234, "", 0)
	got, err := LookupTCP(req, "127.0.0.1:53", dialFn)
	if err != nil {
		t.Fatalf("LookupTCP large fragmented failed: %v", err)
	}
	if !bytes.Equal(got, wantResp) {
		t.Fatalf("LookupTCP got %d bytes, want %d", len(got), len(wantResp))
	}

	if _, err := LookupTCP(nil, "127.0.0.1:53", dialFn); err == nil {
		t.Fatal("expected error for empty TCP DNS request")
	}
	if _, err := lookupUDP([]byte{1, 2, 3}, "127.0.0.1:53", false, 0, nil); err == nil {
		t.Fatal("expected error for short UDP DNS request")
	}
}

func TestDynamicECHCacheEvictionAndFlush(t *testing.T) {
	origCache := Cache
	origThresh := nextEvictThreshold
	CacheMutex.Lock()
	Cache = make(map[string]*Records)
	nextEvictThreshold = maxDNSCacheEntries
	CacheMutex.Unlock()
	t.Cleanup(func() {
		CacheMutex.Lock()
		Cache = origCache
		nextEvictThreshold = origThresh
		CacheMutex.Unlock()
	})

	// Build a minimal HTTPS (Type 65) DNS response with svcParamECH (key=5).
	req := PackRequest("ech.example", 65, 1, "", 0)
	resp := make([]byte, 0, len(req)+32)
	resp = append(resp, req...)
	resp[2], resp[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	echPayload := []byte{0x00, 0x04, 't', 'e', 's', 't'}
	rdata := make([]byte, 0, 3+4+len(echPayload))
	rdata = append(rdata, 0x00, 0x01, 0x00) // priority=1, target="."
	rdata = binary.BigEndian.AppendUint16(rdata, svcParamECH)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(echPayload)))
	rdata = append(rdata, echPayload...)
	resp = append(resp, 0xC0, 0x0C, 0x00, 65, 0x00, 0x01)
	resp = binary.BigEndian.AppendUint32(resp, 60)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
	resp = append(resp, rdata...)

	// Static ECH record (TTL == PermanentTTL) must NOT be overwritten or flushed.
	staticRec := &Records{ECH: &RecordECH{TTL: PermanentTTL, Data: []byte("static")}}
	staticRec.GetAnswers(resp, ServerOptions{})
	if staticRec.ECH == nil || string(staticRec.ECH.Data) != "static" || staticRec.ECH.TTL != PermanentTTL {
		t.Fatalf("static ECH was overwritten: %+v", staticRec.ECH)
	}
	StoreCache("static.example", staticRec)

	// Dynamic ECH entries must be evicted and flushed.
	for i := range maxDNSCacheEntries + 50 {
		rec := &Records{}
		rec.GetAnswers(resp, ServerOptions{})
		if rec.ECH == nil || len(rec.ECH.Data) == 0 || rec.ECH.TTL == PermanentTTL || rec.ECH.TTL <= time.Now().Unix()-1 {
			t.Fatalf("expected dynamic ECH TTL to be set, got %+v", rec.ECH)
		}
		StoreCache("ech-"+strconv.Itoa(i)+".example", rec)
	}

	CacheMutex.RLock()
	cacheLen := len(Cache)
	CacheMutex.RUnlock()
	if cacheLen > maxDNSCacheEntries {
		t.Fatalf("dynamic ECH entries pinned DNS cache: len=%d > %d", cacheLen, maxDNSCacheEntries)
	}

	FlushAllCache()
	RecordMutex.RLock()
	staticKept := staticRec.ECH != nil && staticRec.ECH.TTL == PermanentTTL && string(staticRec.ECH.Data) == "static"
	RecordMutex.RUnlock()
	if !staticKept {
		t.Fatal("FlushAllCache cleared static ECH entry")
	}
}

func TestLookupTCPDNS64TruncatedAndImmutable(t *testing.T) {
	req := PackRequest("example.com", 28, 7, "", 0)
	origReq := bytes.Clone(req)
	prefix := make([]byte, 12)

	// Mock server returns truncated response with ANCOUNT=1 and no answer bytes.
	truncated := bytes.Clone(req)
	truncated[2], truncated[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(truncated[6:8], 1)

	_, err := LookupTCPDNS64(req, "127.0.0.1:53", len(req), prefix, func(_ string, payload []byte) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(truncated)))
			_, _ = s.Write(hdr[:])
			_, _ = s.Write(truncated)
		}()
		return c, nil
	})
	if err == nil {
		t.Fatal("expected error for truncated DNS64 response, got nil")
	}
	if !bytes.Equal(req, origReq) {
		t.Fatalf("LookupTCPDNS64 mutated caller's request buffer: got %x, want %x", req, origReq)
	}
}

func TestLookupTFOOneByteFragmentedReply(t *testing.T) {
	req := PackRequest("example.com", 1, 11, "", 0)
	wantResp := bytes.Clone(req)
	wantResp[2], wantResp[3] = 0x81, 0x80

	resp, err := LookupTFO(req, "127.0.0.1:53", func(_ *net.TCPAddr, _ []byte) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			var frame []byte
			frame = binary.BigEndian.AppendUint16(frame, uint16(len(wantResp)))
			frame = append(frame, wantResp...)
			for _, b := range frame {
				_, _ = s.Write([]byte{b})
			}
		}()
		return c, nil
	})
	if err != nil {
		t.Fatalf("LookupTFO fragmented reply failed: %v", err)
	}
	if !bytes.Equal(resp, wantResp) {
		t.Fatalf("LookupTFO resp = %x, want %x", resp, wantResp)
	}
	if _, err := LookupTFO(make([]byte, 0x10000), "127.0.0.1:53", nil); err == nil {
		t.Fatal("expected error for oversized TFO request")
	}
}

func TestLookupTCPDNS64Max63ByteLabel(t *testing.T) {
	label := strings.Repeat("a", 63)
	domain := label + ".example"
	req := PackRequest(domain, 28, 19, "", 0)
	prefix := []byte{0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0}

	// Build an A response using an uncompressed 63-byte label (0x3F) in the answer RR.
	ipv4Req := PackRequest(domain, 1, 19, "", 0)
	ipv4Resp := bytes.Clone(ipv4Req)
	ipv4Resp[2], ipv4Resp[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(ipv4Resp[6:8], 1)
	ipv4Resp = append(ipv4Resp, 63)
	ipv4Resp = append(ipv4Resp, label...)
	ipv4Resp = append(ipv4Resp, 7)
	ipv4Resp = append(ipv4Resp, "example"...)
	ipv4Resp = append(ipv4Resp, 0)
	ipv4Resp = append(ipv4Resp, 0x00, 0x01, 0x00, 0x01) // TYPE=A, CLASS=IN
	ipv4Resp = binary.BigEndian.AppendUint32(ipv4Resp, 60)
	ipv4Resp = binary.BigEndian.AppendUint16(ipv4Resp, 4)
	ipv4Resp = append(ipv4Resp, 192, 0, 2, 1)

	got, err := LookupTCPDNS64(req, "127.0.0.1:53", len(req), prefix, func(_ string, _ []byte) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(ipv4Resp)))
			_, _ = s.Write(hdr[:])
			_, _ = s.Write(ipv4Resp)
		}()
		return c, nil
	})
	if err != nil {
		t.Fatalf("LookupTCPDNS64 failed for 63-byte label: %v", err)
	}
	wantSuffix := append(bytes.Clone(prefix), 192, 0, 2, 1)
	if len(got) < len(wantSuffix) || !bytes.Equal(got[len(got)-len(wantSuffix):], wantSuffix) {
		t.Fatalf("DNS64 synthesized answer missing expected IPv6 tail: got %x", got)
	}
}
