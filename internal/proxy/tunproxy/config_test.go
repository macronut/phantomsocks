package tunproxy

import (
	"net/netip"
	"testing"
)

func TestParseOptionsDefaults(t *testing.T) {
	opts, err := ParseOptions("", "", 0, false, "")
	if err != nil {
		t.Fatalf("ParseOptions returned unexpected error: %v", err)
	}
	if opts.Name != DefaultDeviceName {
		t.Fatalf("Name = %q, want %q", opts.Name, DefaultDeviceName)
	}
	if opts.MTU != DefaultMTU {
		t.Fatalf("MTU = %d, want %d", opts.MTU, DefaultMTU)
	}
	if len(opts.Addresses) != 0 {
		t.Fatalf("Addresses = %v, want empty", opts.Addresses)
	}
	if opts.MultiQueue {
		t.Fatalf("MultiQueue = true, want false")
	}
}

func TestParseOptionsDualStackAndBareIPs(t *testing.T) {
	opts, err := ParseOptions(" utun9 ", "198.18.0.1/16, fc00::1/64, 10.0.0.1, fd00::2", 8500, true, " /etc/phantomsocks/up.sh ")
	if err != nil {
		t.Fatalf("ParseOptions returned unexpected error: %v", err)
	}
	if opts.Name != "utun9" {
		t.Fatalf("Name = %q, want %q", opts.Name, "utun9")
	}
	if opts.MTU != 8500 {
		t.Fatalf("MTU = %d, want 8500", opts.MTU)
	}
	if !opts.MultiQueue {
		t.Fatalf("MultiQueue = false, want true")
	}
	if opts.Script != "/etc/phantomsocks/up.sh" {
		t.Fatalf("Script = %q, want trimmed path", opts.Script)
	}

	want := []netip.Prefix{
		netip.MustParsePrefix("198.18.0.1/16"),
		netip.MustParsePrefix("fc00::1/64"),
		netip.MustParsePrefix("10.0.0.1/32"),
		netip.MustParsePrefix("fd00::2/128"),
	}
	if len(opts.Addresses) != len(want) {
		t.Fatalf("len(Addresses) = %d, want %d", len(opts.Addresses), len(want))
	}
	for i := range want {
		if opts.Addresses[i] != want[i] {
			t.Fatalf("Addresses[%d] = %v, want %v", i, opts.Addresses[i], want[i])
		}
	}
}

func TestParseOptionsErrors(t *testing.T) {
	tests := []struct {
		name    string
		dev     string
		addr    string
		mtu     int
	}{
		{name: "too long name", dev: "abcdefghijklmnop"},
		{name: "slash in name", dev: "tun/0"},
		{name: "space in name", dev: "tun 0"},
		{name: "invalid addr", dev: "tun0", addr: "not-an-ip"},
		{name: "invalid cidr", dev: "tun0", addr: "198.18.0.1/99"},
		{name: "ipv6 zone", dev: "tun0", addr: "fe80::1%eth0"},
		{name: "unspecified v4", dev: "tun0", addr: "0.0.0.0/24"},
		{name: "unspecified v6", dev: "tun0", addr: "::/64"},
		{name: "mtu too small", dev: "tun0", mtu: 500},
		{name: "mtu too large", dev: "tun0", mtu: 70000},
		{name: "ipv6 mtu below 1280", dev: "tun0", addr: "fc00::1/64", mtu: 1200},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseOptions(tc.dev, tc.addr, tc.mtu, false, ""); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
