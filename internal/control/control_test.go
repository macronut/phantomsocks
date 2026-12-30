package control

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
)

func resetState(t *testing.T) {
	t.Helper()
	prevProfile := config.DefaultProfile
	prevOutbound := config.DefaultOutbound

	dns.CacheMutex.Lock()
	prevCache := dns.Cache
	dns.Cache = make(map[string]*dns.Records)
	dns.CacheMutex.Unlock()

	t.Cleanup(func() {
		config.DefaultProfile = prevProfile
		config.DefaultOutbound = prevOutbound
		dns.CacheMutex.Lock()
		dns.Cache = prevCache
		dns.CacheMutex.Unlock()
	})
}

func TestLookupHost(t *testing.T) {
	resetState(t)

	config.DefaultProfile = nil
	config.DefaultOutbound = nil

	if _, err := LookupHost(""); !errors.Is(err, ErrEmptyDomain) {
		t.Fatalf("expected ErrEmptyDomain, got %v", err)
	}
	if _, err := LookupHost("example.com"); !errors.Is(err, ErrNoDefaultProfile) {
		t.Fatalf("expected ErrNoDefaultProfile, got %v", err)
	}

	config.DefaultProfile = new(config.Profile)
	if _, err := LookupHost("example.com"); !errors.Is(err, ErrNoOutbound) {
		t.Fatalf("expected ErrNoOutbound, got %v", err)
	}

	ob := &config.Outbound{Hints: config.Hints{IP: config.IPHintIPv4}}
	config.DefaultOutbound = ob
	wantIP := net.IPv4(198, 51, 100, 10).To4()
	dns.StoreCache("example.com", &dns.Records{
		IPv4Hint: &dns.RecordAddresses{TTL: dns.PermanentTTL, Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.10")}},
	})

	addrs, err := LookupHost("example.com")
	if err != nil {
		t.Fatalf("LookupHost returned unexpected error: %v", err)
	}
	if len(addrs) != 1 || !addrs[0].Equal(wantIP) {
		t.Fatalf("LookupHost got %v, want [%v]", addrs, wantIP)
	}
}

func TestLoadProfile(t *testing.T) {
	resetState(t)

	config.DefaultProfile = nil
	config.DefaultOutbound = nil

	if err := LoadProfile(""); !errors.Is(err, ErrEmptyFilename) {
		t.Fatalf("expected ErrEmptyFilename, got %v", err)
	}
	if err := LoadProfile("nonexistent.conf"); !errors.Is(err, ErrNoDefaultProfile) {
		t.Fatalf("expected ErrNoDefaultProfile, got %v", err)
	}

	config.ConfigureOutbounds([]config.OutboundConfig{
		{Name: "default"},
	})

	profilePath := filepath.Join(t.TempDir(), "test.conf")
	content := "[default]\nexample.test=203.0.113.5\n"
	if err := os.WriteFile(profilePath, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp profile: %v", err)
	}

	if err := LoadProfile(profilePath); err != nil {
		t.Fatalf("LoadProfile failed: %v", err)
	}

	addrs, err := LookupHost("example.test")
	if err != nil {
		t.Fatalf("LookupHost after LoadProfile failed: %v", err)
	}
	wantIP := net.IPv4(203, 0, 113, 5).To4()
	if len(addrs) != 1 || !addrs[0].Equal(wantIP) {
		t.Fatalf("LookupHost got %v, want [%v]", addrs, wantIP)
	}
}

func TestFlushDNS(t *testing.T) {
	resetState(t)

	staticIP := netip.MustParseAddr("198.51.100.1")
	dynIPv4 := netip.MustParseAddr("198.51.100.2")
	dynIPv6 := netip.MustParseAddr("2001:db8::2")

	dns.StoreCache("static.example", &dns.Records{
		IPv4Hint: &dns.RecordAddresses{TTL: dns.PermanentTTL, Addresses: []netip.Addr{staticIP}},
	})
	dns.StoreCache("dynamic.example", &dns.Records{
		IPv4Hint: &dns.RecordAddresses{TTL: 3600, Addresses: []netip.Addr{dynIPv4}},
	})
	dns.StoreCache("mixed.example", &dns.Records{
		IPv4Hint: &dns.RecordAddresses{TTL: dns.PermanentTTL, Addresses: []netip.Addr{staticIP}},
		IPv6Hint: &dns.RecordAddresses{TTL: 3600, Addresses: []netip.Addr{dynIPv6}},
	})
	dns.StoreCache("empty.example", &dns.Records{})

	// Flushing a missing or static-only entry does nothing.
	if n := FlushDNS("missing.example"); n != 0 {
		t.Fatalf("FlushDNS(missing) = %d, want 0", n)
	}
	if n := FlushDNS("static.example"); n != 0 {
		t.Fatalf("FlushDNS(static) = %d, want 0", n)
	}
	if got := dns.LoadCache("static.example"); got == nil || got.IPv4Hint == nil {
		t.Fatalf("static IPv4Hint was unexpectedly cleared")
	}

	// Flushing a single dynamic domain clears only that domain's dynamic hint.
	if n := FlushDNS("dynamic.example"); n != 1 {
		t.Fatalf("FlushDNS(dynamic) = %d, want 1", n)
	}
	if got := dns.LoadCache("dynamic.example"); got == nil || got.IPv4Hint != nil {
		t.Fatalf("dynamic IPv4Hint was not cleared")
	}
	if got := dns.LoadCache("mixed.example"); got == nil || got.IPv6Hint == nil {
		t.Fatalf("mixed IPv6Hint should still be cached")
	}

	// Flushing "all" clears remaining dynamic hints while keeping static TTL=0 entries
	// and handling nil hint fields safely.
	if n := FlushDNS("all"); n != 1 {
		t.Fatalf("FlushDNS(all) = %d, want 1", n)
	}
	mixed := dns.LoadCache("mixed.example")
	if mixed == nil || mixed.IPv4Hint == nil || mixed.IPv6Hint != nil {
		t.Fatalf("unexpected mixed.example state after flush all: %+v", mixed)
	}

	// Re-populate and verify empty target also flushes all.
	dns.StoreCache("again.example", &dns.Records{
		IPv6Hint: &dns.RecordAddresses{TTL: 120, Addresses: []netip.Addr{dynIPv6}},
	})
	if n := FlushDNS(""); n != 1 {
		t.Fatalf("FlushDNS(\"\") = %d, want 1", n)
	}
	if got := dns.LoadCache("again.example"); got == nil || got.IPv6Hint != nil {
		t.Fatalf("again.example IPv6Hint was not cleared")
	}
}
