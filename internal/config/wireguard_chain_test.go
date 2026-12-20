//go:build wireguard

package config

import "testing"

func TestWireGuardRejectsInvalidChain(t *testing.T) {
	defer Reset()
	ConfigureOutbounds([]OutboundConfig{
		{Name: "tcp", Protocol: "socks4"},
		{Name: "plain", Protocol: "http"},
		{Name: "default"},
		{Name: "a", Protocol: "wireguard", Device: "@tcp"},
		{Name: "b", Protocol: "wireguard", Device: "@plain"},
		{Name: "c", Protocol: "wireguard", Device: "@missing"},
		{Name: "d", Protocol: "wireguard", Device: "@e"},
		{Name: "e", Protocol: "wireguard", Device: "@d"},
	})
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		if outboundsMap[name] != nil {
			t.Errorf("accepted invalid route %s", name)
		}
	}
}
