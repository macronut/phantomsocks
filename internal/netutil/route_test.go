//go:build pcap || tunnel || rawsocket || bpf

package netutil

import "testing"

func TestRouteDevice(t *testing.T) {
	lookup := func(ip string) string {
		if ip == "192.0.2.2" {
			return "Ethernet"
		}
		return ""
	}
	for _, tc := range []struct{ os, out, want string }{
		{"linux", "default via 192.0.2.1 dev eth0 metric 1\n", "eth0"},
		{"windows", "0.0.0.0 0.0.0.0 gateway 192.0.2.1 1\r\n0.0.0.0 0.0.0.0 gateway 192.0.2.2 2", "Ethernet"},
		{"darwin", "route to: default\n   interface: en0\n", "en0"},
		{"windows", "0.0.0.0 0.0.0.0", ""},
		{"linux", "192.0.2.0/24 dev eth0", ""},
	} {
		if got := routeDevice(tc.os, tc.out, lookup); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.os, got, tc.want)
		}
	}
}
