//go:build wireguard

package config

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net/netip"
	"testing"
)

func TestWireGuardOutbound(t *testing.T) {
	defer Reset()
	a, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.StdEncoding.EncodeToString
	ConfigureOutbounds([]OutboundConfig{
		{Name: "via", Device: "@wg"},
		{Name: "wg", Protocol: "wireguard", Address: "127.0.0.1:51820", PrivateKey: enc(a.Bytes()), PublicKey: enc(b.PublicKey().Bytes()), Tunnel: &TunnelConfig{
			IP4Addr: "10.0.0.2",
		}},
	})
	wg := outboundsMap["wg"]
	if wg == nil || wg.Tunnel == nil || wg.Protocol != ProtocolWireGuard {
		t.Fatal("missing WireGuard endpoint")
	}
	for _, name := range []string{"wg", "via"} {
		ob := outboundsMap[name]
		if ob == nil || ob.TunnelEndpoint() != wg.Tunnel || !ob.SupportsOuterUDP() || ob.Hints.IP&IPHintIPv4 == 0 || !ob.TunnelAcceptsAddr(netip.MustParseAddr("10.0.0.3")) || !ob.TunnelAcceptsAddr(netip.MustParseAddr("192.0.2.1")) || ob.TunnelAcceptsAddr(netip.MustParseAddr("fd00::1")) {
			t.Fatalf("invalid route %s", name)
		}
	}
}
