package config

import (
	"net"
	"testing"
)

func TestLongIPv6Prefixes(t *testing.T) {
	old := DefaultProfile
	defer func() { DefaultProfile = old }()
	DefaultProfile = new(Profile)
	short, mid, exact := &Outbound{}, &Outbound{}, &Outbound{}
	addProfileRoute(DefaultProfile, "2001:db8::/64", short)
	addProfileRoute(DefaultProfile, "2001:db8::11/128", exact)
	addProfileRoute(DefaultProfile, "2001:db8::/96", mid)
	for addr, want := range map[string]*Outbound{"2001:db8::11": exact, "2001:db8::12": mid, "2001:db8::1:0:0": short} {
		if got := DefaultProfile.GetOutboundByIP(net.ParseIP(addr)); got != want {
			t.Errorf("%s: got %p, want %p", addr, got, want)
		}
	}
}
