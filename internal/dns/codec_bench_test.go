package dns

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestCachedResponseMatchesAnswers(t *testing.T) {
	rec := Records{
		IPv4Hint: &RecordAddresses{TTL: PermanentTTL, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
		IPv6Hint: &RecordAddresses{TTL: PermanentTTL, Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::1")}},
		ALPN:     ALPNHTTP3, ECH: &RecordECH{TTL: PermanentTTL, Data: []byte{1, 2, 3}},
	}
	for _, kind := range []int{qtypeA, qtypeAAAA, qtypeHTTPS} {
		req := PackRequest("example.com", uint16(kind), 42, "", 0)
		count, answers := rec.PackAnswers(kind, 60)
		resp := rec.BuildResponse(req, kind, 60)
		if count != 1 || len(resp) != len(req)+len(answers) || resp[7] != 1 ||
			!bytes.Equal(resp[12:len(req)], req[12:]) || !bytes.Equal(resp[len(req):], answers) {
			t.Fatalf("inconsistent cached response for type %d", kind)
		}
	}
}

func TestQueryByteLengths(t *testing.T) {
	const name = "测试.example"
	req := PackRequest(name, 1, 42, "", 0)
	got, kind, end := GetQName(req)
	if got != name || kind != 1 || end != len(req) {
		t.Fatalf("decoded %q, type %d, end %d", got, kind, end)
	}
}

func TestVirtualHTTPSLargeECH(t *testing.T) {
	req := PackRequest("example.com", qtypeHTTPS, 42, "", 0)
	rec := Records{Index: 1, ALPN: ALPNHTTP2 | ALPNHTTP3, ECH: &RecordECH{TTL: PermanentTTL, Data: bytes.Repeat([]byte{42}, 600)}}
	resp := rec.BuildResponse(req, qtypeHTTPS, 60)
	if len(resp) != len(req)+43+len(rec.ECH.Data) || !bytes.HasSuffix(resp, rec.ECH.Data) {
		t.Fatalf("unexpected HTTPS response length %d", len(resp))
	}
}

func BenchmarkDNS(b *testing.B) {
	const name = "www.example.com"
	req := PackRequest(name, 1, 42, "", 0)
	rec := Records{Index: 1}
	cached := Records{IPv4Hint: &RecordAddresses{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}}}
	b.Run("CachedA", func(b *testing.B) {
		for b.Loop() {
			cached.BuildResponse(req, 1, 60)
		}
	})
	b.Run("Query", func(b *testing.B) {
		for b.Loop() {
			PackRequest(name, 1, 42, "", 0)
		}
	})
	b.Run("Parse", func(b *testing.B) {
		for b.Loop() {
			GetQName(req)
		}
	})
	b.Run("VirtualA", func(b *testing.B) {
		for b.Loop() {
			rec.BuildResponse(req, 1, 60)
		}
	})
}
