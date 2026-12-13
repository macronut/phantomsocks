package resolver

import (
	"encoding/binary"
	"testing"

	"github.com/macronut/phantomsocks/internal/dns"
)

func TestCachedAddress(t *testing.T) {
	for _, kind := range []int{1, 28} {
		for _, ttl := range []int64{0, 99, 100, 101} {
			r := &dns.Records{Index: 1, IPv4Hint: &dns.RecordAddresses{TTL: ttl}, IPv6Hint: &dns.RecordAddresses{TTL: ttl}}
			want := ttl == 0 || ttl > 100
			if cachedAddress(r, kind, 100) != want ||
				(r.IPv4Hint != nil) != (kind != 1 || want) ||
				(r.IPv6Hint != nil) != (kind != 28 || want) {
				t.Fatalf("wrong expiry for type %d ttl %d", kind, ttl)
			}
		}
		if cachedAddress(&dns.Records{}, kind, 100) || !cachedAddress(&dns.Records{Index: 1}, kind, 100) {
			t.Fatal("wrong virtual address fallback")
		}
	}
}

func TestShortDNSRequest(t *testing.T) {
	for n := range 12 {
		_, response := NSRequest(make([]byte, n), true)
		if len(response) != 0 {
			t.Fatalf("short request of length %d produced a response", n)
		}
	}

	request := dns.PackRequest("example.com", 1, 123, "", 0)
	response := dns.BuildServfail(request)
	if len(response) != len(request) || binary.BigEndian.Uint16(response[:2]) != 123 || response[3] != 0x82 {
		t.Fatalf("invalid SERVFAIL response: %x", response)
	}
}
