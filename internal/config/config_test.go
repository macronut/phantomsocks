package config

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/packet"
)

func TestCreateDNSAndSharedReference(t *testing.T) {
	prevProfile := DefaultProfile
	prevOutbound := DefaultOutbound
	prevOutbounds := outboundsMap
	prevDNS := dnsMap
	t.Cleanup(func() {
		DefaultProfile = prevProfile
		DefaultOutbound = prevOutbound
		outboundsMap = prevOutbounds
		dnsMap = prevDNS
	})

	CreateDNS([]DNSConfig{
		{Name: "google", Address: "udp://8.8.8.8:53/?ecs=1.2.3.4"},
		{Name: "dot", Protocol: "tls", Address: "8.8.8.8:853"},
		{Name: "doh", Address: "https://8.8.8.8/dns-query?domain=dns.google"},
		{
			Name:      "multi",
			Address:   "udp://8.8.4.4:53",
			Hint:      "ipv4,multi-query,keep-alive,insecure",
			ECS:       "1.2.3.4",
			BadSubnet: "127.0.0.0/8",
			Fallback:  "9.9.9.9",
			Delay:     25,
		},
	})

	ConfigureOutbounds([]OutboundConfig{
		{Name: "default", DNS: "google"},
		{Name: "https", DNS: "google", Hint: "https"},
		{Name: "tls", DNS: "dot"},
		{Name: "inline1", DNS: "udp://9.9.9.9:53"},
		{Name: "inline2", DNS: "udp://9.9.9.9:53"},
		{Name: "missing", DNS: "does-not-exist"},
	})

	google := GetDNS("google")
	if google == nil || google.URL.Scheme != "udp" || google.URL.Host != "8.8.8.8:53" || google.Options.ECS != "1.2.3.4" || google.Options.Hints&dns.HintECS == 0 {
		t.Fatalf("unexpected google upstream: %+v", google)
	}

	multi := GetDNS("multi")
	wantHints := dns.HintIPv4 | dns.HintMultiQuery | dns.HintKeepAlive | dns.HintInsecure | dns.HintECS | dns.HintBadSubnet | dns.HintFallback4 | dns.HintDelay
	if multi == nil || multi.Options.Hints != wantHints {
		t.Fatalf("unexpected multi DNS hints: got %#x want %#x", multi.Options.Hints, wantHints)
	}

	def := GetOutboundByName("default")
	httpsOb := GetOutboundByName("https")
	if def.DNS != google || httpsOb.DNS != google {
		t.Fatalf("expected default and https outbounds to share google DNS instance: def=%p https=%p google=%p", def.DNS, httpsOb.DNS, google)
	}

	tlsOb := GetOutboundByName("tls")
	if tlsOb.DNS == nil || tlsOb.DNS.URL.Scheme != "tls" || tlsOb.DNS.URL.Host != "8.8.8.8:853" {
		t.Fatalf("unexpected tls DNS upstream: %+v", tlsOb.DNS)
	}

	inline1 := GetOutboundByName("inline1")
	inline2 := GetOutboundByName("inline2")
	if inline1.DNS == nil || inline1.DNS != inline2.DNS {
		t.Fatalf("expected identical inline DNS URLs to share one instance: inline1=%p inline2=%p", inline1.DNS, inline2.DNS)
	}

	missing := GetOutboundByName("missing")
	if missing.DNS != nil {
		t.Fatalf("expected unknown DNS reference to leave DNS nil, got %+v", missing.DNS)
	}
}

func TestQUICWriteOptionsHints(t *testing.T) {
	prevProfile := DefaultProfile
	prevOutbound := DefaultOutbound
	prevOutbounds := outboundsMap
	prevDNS := dnsMap
	t.Cleanup(func() {
		DefaultProfile = prevProfile
		DefaultOutbound = prevOutbound
		outboundsMap = prevOutbounds
		dnsMap = prevDNS
	})

	ConfigureOutbounds([]OutboundConfig{
		{Name: "default"},
		{Name: "bogus", Hint: "quic-bogus"},
		{Name: "ack", Hint: "quic-ack"},
		{Name: "both", Hint: "quic-frag,quic-bogus,quic-ack,quic-ttl", TTL: 3, MaxTTL: 64},
		{Name: "tls", Hint: "tls-frag,tls-subfrag,tls-diffver,insecure"},
	})

	bogus := GetOutboundByName("bogus")
	if bogus.Hints.QUIC != QUICHintBogus || bogus.Hints.UDP != UDPHintQUIC {
		t.Fatalf("unexpected bogus hints: %+v", bogus.Hints)
	}
	bogusOpts := bogus.QUICWriteOptions()
	if !bogusOpts.BogusCrypto || bogusOpts.PrefixACK || bogusOpts.FakeTTL != 0 {
		t.Fatalf("unexpected bogus QUICWriteOptions: %+v", bogusOpts)
	}

	ack := GetOutboundByName("ack")
	if ack.Hints.QUIC != QUICHintACK || ack.Hints.UDP != UDPHintQUIC {
		t.Fatalf("unexpected ack hints: %+v", ack.Hints)
	}
	ackOpts := ack.QUICWriteOptions()
	if ackOpts.BogusCrypto || !ackOpts.PrefixACK {
		t.Fatalf("unexpected ack QUICWriteOptions: %+v", ackOpts)
	}

	both := GetOutboundByName("both")
	bothOpts := both.QUICWriteOptions()
	if !bothOpts.BogusCrypto || !bothOpts.PrefixACK || bothOpts.FakeTTL != 3 || bothOpts.RestoreTTL != 64 {
		t.Fatalf("unexpected combined QUICWriteOptions: %+v", bothOpts)
	}

	tlsOb := GetOutboundByName("tls")
	if tlsOb.Hints.TLS != (TLSHintRecordFrag | TLSHintInsecure) {
		t.Fatalf("unexpected TLS hints: got %#x want %#x", tlsOb.Hints.TLS, TLSHintRecordFrag|TLSHintInsecure)
	}
}

func TestOutboundLogValueRedactsAuthorization(t *testing.T) {
	prevProfile := DefaultProfile
	prevOutbound := DefaultOutbound
	prevOutbounds := outboundsMap
	prevDNS := dnsMap
	t.Cleanup(func() {
		DefaultProfile = prevProfile
		DefaultOutbound = prevOutbound
		outboundsMap = prevOutbounds
		dnsMap = prevDNS
	})

	ConfigureOutbounds([]OutboundConfig{
		{Name: "default"},
		{Name: "http-noauth", Protocol: "http", Address: "127.0.0.1:8080"},
		{Name: "http-auth", Protocol: "http", Address: "127.0.0.1:8080", Username: "alice", Password: "super-secret"},
		{Name: "socks5-auth", Protocol: "socks5", Address: "127.0.0.1:1080", Username: "alice", Password: "super-secret"},
	})

	noAuth := GetOutboundByName("http-noauth")
	if noAuth.Authorization != "" {
		t.Fatalf("expected empty Authorization when no credentials configured, got %q", noAuth.Authorization)
	}

	withAuth := GetOutboundByName("http-auth")
	if !strings.HasPrefix(withAuth.Authorization, "Basic ") {
		t.Fatalf("expected Basic Authorization header, got %q", withAuth.Authorization)
	}

	socks5Auth := GetOutboundByName("socks5-auth")
	wantSocks5Auth := "\x01\x05alice\x0csuper-secret"
	if socks5Auth.Authorization != wantSocks5Auth {
		t.Fatalf("expected socks5 Authorization %x, got %x", wantSocks5Auth, socks5Auth.Authorization)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("route", "outbound", withAuth, "socks5", socks5Auth)
	out := buf.String()
	if strings.Contains(out, withAuth.Authorization) || strings.Contains(out, "super-secret") {
		t.Fatalf("log output leaked credentials: %s", out)
	}
	if !strings.Contains(out, "outbound.protocol=http") || !strings.Contains(out, "outbound.address=127.0.0.1:8080") {
		t.Fatalf("unexpected Outbound LogValue output: %s", out)
	}
}

func TestTunnelOutboundConfig(t *testing.T) {
	prevProfile := DefaultProfile
	prevOutbound := DefaultOutbound
	prevOutbounds := outboundsMap
	prevDNS := dnsMap
	t.Cleanup(func() {
		CloseOutbounds()
		DefaultProfile = prevProfile
		DefaultOutbound = prevOutbound
		outboundsMap = prevOutbounds
		dnsMap = prevDNS
	})

	raw := `[
		{
			"name": "6in4",
			"protocol": "6in4",
			"device": "eth0",
			"address": "203.0.113.26",
			"mtu": 1280,
			"tunnel": {
				"ip6addr": "2001:db8:1::2/64",
				"tunnel_id": "123456",
				"username": "alice",
				"update_key": "secret",
				"interval": 300
			}
		},
		{
			"name": "auto-6to4",
			"protocol": "6to4",
			"device": "eth0",
			"hint": "tfo,synx2,ttl,df,oob"
		}
	]`

	var cfgs []OutboundConfig
	if err := json.Unmarshal([]byte(raw), &cfgs); err != nil {
		t.Fatalf("unmarshal OutboundConfig: %v", err)
	}
	if cfgs[0].Tunnel == nil || cfgs[0].Tunnel.IP6Addr != "2001:db8:1::2/64" || cfgs[0].Tunnel.TunnelID != "123456" || cfgs[0].Tunnel.UpdateKey != "secret" || cfgs[0].Tunnel.Interval != 300 {
		t.Fatalf("unexpected 6in4 OutboundConfig: %+v, Tunnel=%+v", cfgs[0], cfgs[0].Tunnel)
	}

	ConfigureOutbounds(cfgs)
	ob6in4 := GetOutboundByName("6in4")
	if ob6in4 == nil || ob6in4.Protocol != Protocol6in4 {
		t.Fatalf("unexpected 6in4 outbound: %+v", ob6in4)
	}
	if ob6in4.Hints.IP&IPHintIPv6 == 0 || ob6in4.Hints.IP&IPHintIPv4 != 0 {
		t.Fatalf("6in4 outbound should default to IPHintIPv6, got %#x", ob6in4.Hints.IP)
	}
	if protocolName(ob6in4.Protocol) != "6in4" {
		t.Fatalf("protocolName(Protocol6in4) = %q, want 6in4", protocolName(ob6in4.Protocol))
	}

	ob6to4 := GetOutboundByName("auto-6to4")
	if ob6to4 == nil || ob6to4.Protocol != Protocol6to4 {
		t.Fatalf("unexpected 6to4 outbound: %+v", ob6to4)
	}
	if ob6to4.Hints.IP&IPHintIPv6 == 0 || ob6to4.Hints.IP&IPHintIPv4 != 0 {
		t.Fatalf("6to4 outbound should default to IPHintIPv6, got %#x", ob6to4.Hints.IP)
	}
	wantTCP := TCPHintTFO | TCPHintSYNX2 | TCPHintTTL | TCPHintDF
	if ob6to4.Hints.TCP != wantTCP {
		t.Fatalf("6to4 TCP hints = %#x, want %#x (tunnel hints should include synx2 and exclude oob)", ob6to4.Hints.TCP, wantTCP)
	}
	if protocolName(ob6to4.Protocol) != "6to4" {
		t.Fatalf("protocolName(Protocol6to4) = %q, want 6to4", protocolName(ob6to4.Protocol))
	}
}

func TestHTTP3AndConnectIPOutboundConfig(t *testing.T) {
	prevProfile := DefaultProfile
	prevOutbound := DefaultOutbound
	prevOutbounds := outboundsMap
	prevDNS := dnsMap
	t.Cleanup(func() {
		CloseOutbounds()
		DefaultProfile = prevProfile
		DefaultOutbound = prevOutbound
		outboundsMap = prevOutbounds
		dnsMap = prevDNS
	})

	raw := `[
		{
			"name": "http-udp",
			"protocol": "http",
			"address": "proxy.example.com:8080",
			"hint": "udp"
		},
		{
			"name": "https-hint",
			"protocol": "http",
			"address": "proxy.example.com:443",
			"hint": "https,insecure"
		},
		{
			"name": "https-udp",
			"protocol": "http",
			"address": "proxy.example.com:443",
			"hint": "https,udp"
		},
		{
			"name": "h2-proxy",
			"protocol": "http",
			"address": "proxy.example.com:443",
			"username": "alice",
			"password": "secret",
			"hint": "h2,udp,insecure"
		},
		{
			"name": "h2-tcp-only",
			"protocol": "http",
			"address": "proxy.example.com:443",
			"hint": "h2"
		},
		{
			"name": "h3-proxy",
			"protocol": "http",
			"address": "https://proxy.example.com/.well-known/masque/udp/{target_host}/{target_port}/",
			"username": "alice",
			"password": "secret",
			"hint": "h3,udp,quic-frag,insecure"
		},
		{
			"name": "h3-alias",
			"protocol": "h3",
			"address": "proxy.example.com:443"
		},
		{
			"name": "cip-dual",
			"protocol": "connect-ip",
			"address": "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/",
			"username": "alice",
			"password": "secret",
			"hint": "quic-frag,insecure",
			"mtu": 1280
		},
		{
			"name": "cip-h2",
			"protocol": "connect-ip",
			"device": "eth0",
			"address": "masque.example.com:443",
			"hint": "h2,ttl,tcp-frag,tls-frag,tfo",
			"ttl": 5,
			"mtu": 1280
		},
		{
			"name": "cip-v4",
			"protocol": "connect-ip",
			"address": "masque.example.com:443",
			"private_key": "dGVzdC1rZXk=",
			"public_key": "dGVzdC1wdWI=",
			"tunnel": {
				"uri": "https://tunnel.example.net/",
				"ip4addr": "10.200.0.2/32"
			}
		},
		{
			"name": "cip-v6",
			"protocol": "connect-ip",
			"address": "masque.example.com:443",
			"tunnel": {
				"ip6addr": "2001:db8:1::2/128"
			}
		}
	]`

	var cfgs []OutboundConfig
	if err := json.Unmarshal([]byte(raw), &cfgs); err != nil {
		t.Fatalf("unmarshal OutboundConfig: %v", err)
	}
	if cfgs[9].Tunnel == nil || cfgs[9].Tunnel.IP4Addr != "10.200.0.2/32" || cfgs[9].Tunnel.URI != "https://tunnel.example.net/" || cfgs[9].PrivateKey != "dGVzdC1rZXk=" || cfgs[9].PublicKey != "dGVzdC1wdWI=" {
		t.Fatalf("unexpected cip-v4 config: %+v %+v", cfgs[9], cfgs[9].Tunnel)
	}

	devices := ConfigureOutbounds(cfgs)

	obHTTPUDP := GetOutboundByName("http-udp")
	if obHTTPUDP == nil || obHTTPUDP.Protocol != ProtocolHTTP || obHTTPUDP.IsHTTPSProxy() || !obHTTPUDP.SupportsConnectUDP() {
		t.Fatalf("unexpected http-udp outbound: %+v", obHTTPUDP)
	}

	obHTTPS := GetOutboundByName("https-hint")
	if obHTTPS == nil || obHTTPS.Protocol != ProtocolHTTP || !obHTTPS.IsHTTPSProxy() || obHTTPS.SupportsConnectUDP() {
		t.Fatalf("unexpected https-hint outbound: %+v", obHTTPS)
	}

	obHTTPSUDP := GetOutboundByName("https-udp")
	if obHTTPSUDP == nil || obHTTPSUDP.Protocol != ProtocolHTTP || !obHTTPSUDP.IsHTTPSProxy() || !obHTTPSUDP.SupportsConnectUDP() {
		t.Fatalf("unexpected https-udp outbound: %+v", obHTTPSUDP)
	}

	obH2Proxy := GetOutboundByName("h2-proxy")
	if obH2Proxy == nil || obH2Proxy.Protocol != ProtocolHTTP || !obH2Proxy.IsHTTP2Proxy() || !obH2Proxy.SupportsConnectUDP() {
		t.Fatalf("unexpected h2-proxy outbound: %+v", obH2Proxy)
	}
	obH2TCPOnly := GetOutboundByName("h2-tcp-only")
	if obH2TCPOnly == nil || !obH2TCPOnly.IsHTTP2Proxy() || obH2TCPOnly.SupportsConnectUDP() {
		t.Fatalf("unexpected h2-tcp-only outbound: %+v", obH2TCPOnly)
	}

	obH3 := GetOutboundByName("h3-proxy")
	if obH3 == nil || obH3.Protocol != ProtocolHTTP || !obH3.IsHTTP3Proxy() || !obH3.SupportsConnectUDP() {
		t.Fatalf("unexpected h3-proxy outbound: %+v", obH3)
	}
	if protocolName(obH3.Protocol) != "http" {
		t.Fatalf("protocolName(ProtocolHTTP) = %q, want http", protocolName(obH3.Protocol))
	}
	if obH3.Authorization != "Basic YWxpY2U6c2VjcmV0" {
		t.Fatalf("h3 Authorization = %q", obH3.Authorization)
	}
	if obH3.Hints.QUIC != QUICHintFrag || obH3.Hints.TLS != TLSHintInsecure {
		t.Fatalf("unexpected h3 hints: %+v", obH3.Hints)
	}

	obH3Alias := GetOutboundByName("h3-alias")
	if obH3Alias == nil || obH3Alias.Protocol != ProtocolHTTP || !obH3Alias.IsHTTP3Proxy() || obH3Alias.SupportsConnectUDP() {
		t.Fatalf("unexpected h3-alias outbound: %+v", obH3Alias)
	}

	obDual := GetOutboundByName("cip-dual")
	if obDual == nil || obDual.Protocol != ProtocolConnectIP {
		t.Fatalf("unexpected cip-dual outbound: %+v", obDual)
	}
	if protocolName(obDual.Protocol) != "connect-ip" {
		t.Fatalf("protocolName(ProtocolConnectIP) = %q, want connect-ip", protocolName(obDual.Protocol))
	}
	if obDual.Authorization != "Basic YWxpY2U6c2VjcmV0" {
		t.Fatalf("Authorization = %q, want Basic YWxpY2U6c2VjcmV0", obDual.Authorization)
	}
	if obDual.Hints.IP != IPHintIPv4|IPHintIPv6 {
		t.Fatalf("cip-dual IP hints = %#x, want dual-stack %#x", obDual.Hints.IP, IPHintIPv4|IPHintIPv6)
	}
	if obDual.Hints.QUIC != QUICHintFrag || obDual.Hints.TLS != TLSHintInsecure || obDual.Hints.TCP != 0 {
		t.Fatalf("unexpected cip-dual hints: %+v", obDual.Hints)
	}
	if obDual.ConnectIPUsesHTTP2() == masque.ConnectIPHTTP3Supported() {
		t.Fatalf("cip-dual ConnectIPUsesHTTP2() = %v, want %v (ConnectIPHTTP3Supported=%v)",
			obDual.ConnectIPUsesHTTP2(), !masque.ConnectIPHTTP3Supported(), masque.ConnectIPHTTP3Supported())
	}

	obH2 := GetOutboundByName("cip-h2")
	if obH2 == nil || obH2.Protocol != ProtocolConnectIP {
		t.Fatalf("unexpected cip-h2 outbound: %+v", obH2)
	}
	if !obH2.ConnectIPUsesHTTP2() {
		t.Fatal("expected cip-h2 ConnectIPUsesHTTP2() = true")
	}
	if obH2.Hints.HTTP != HTTPHintHTTP2 || obH2.Hints.TCP != (TCPHintTTL|TCPHintFrag|TCPHintTFO) || obH2.Hints.TLS != TLSHintFrag {
		t.Fatalf("unexpected cip-h2 hints: %+v", obH2.Hints)
	}
	if len(devices) != 1 || devices[0] != "eth0" {
		t.Fatalf("expected H2 connect-ip with ttl hint to register capture device eth0, got %v", devices)
	}

	obV4 := GetOutboundByName("cip-v4")
	if obV4 == nil || obV4.Hints.IP != IPHintIPv4 {
		t.Fatalf("cip-v4 IP hints = %#x, want IPHintIPv4", obV4.Hints.IP)
	}

	obV6 := GetOutboundByName("cip-v6")
	if obV6 == nil || obV6.Hints.IP != IPHintIPv6 {
		t.Fatalf("cip-v6 IP hints = %#x, want IPHintIPv6", obV6.Hints.IP)
	}
}

func TestDeviceOutboundReference(t *testing.T) {
	prevProfile := DefaultProfile
	prevOutbound := DefaultOutbound
	prevOutbounds := outboundsMap
	prevDNS := dnsMap
	t.Cleanup(func() {
		CloseOutbounds()
		DefaultProfile = prevProfile
		DefaultOutbound = prevOutbound
		outboundsMap = prevOutbounds
		dnsMap = prevDNS
	})

	CreateDNS([]DNSConfig{
		{Name: "doh", Address: "https://1.1.1.1/dns-query"},
		{Name: "alt", Address: "udp://8.8.8.8:53"},
	})

	// Deliberately place @6in4 references both before and after 6in4,
	// including a chained @6in4-ttl -> @6in4 reference and forward Fallback.
	devices := ConfigureOutbounds([]OutboundConfig{
		{
			Name:     "6in4-tfo",
			Device:   "@6in4",
			Hint:     "tfo,quic",
			Fallback: "6in4-ttl",
		},
		{
			Name:   "6in4-chain",
			Device: "@6in4-ttl",
			Hint:   "w-csum,tls-frag",
			DNS:    "alt",
		},
		{
			Name:    "default",
			DNS:     "doh",
			Address: "",
		},
		{
			Name:     "6in4",
			Protocol: "6in4",
			Device:   "eth0",
			Address:  "203.0.113.26",
			DNS:      "doh",
			MTU:      1280,
			Tunnel: &TunnelConfig{
				IP6Addr: "2001:db8:1::2/64",
			},
		},
		{
			Name:   "6in4-ttl",
			Device: "@6in4",
			Hint:   "ttl,tcp-frag,quic-ttl",
			TTL:    3,
		},
		{
			Name:     "6in4-nat64",
			Protocol: "nat64",
			Device:   "@6in4",
			Address:  "64:ff9b::",
			Hint:     "ttl",
			TTL:      4,
		},
		{
			Name:     "6in4-socks4",
			Protocol: "socks4",
			Device:   "@6in4",
			Address:  "[2001:db8:9::1]:1080",
		},
		{
			Name:     "6in4-socks5",
			Protocol: "socks5",
			Device:   "@6in4",
			Address:  "[2001:db8:9::1]:1080",
			Hint:     "ttl",
			TTL:      5,
		},
		{
			Name:     "6in4-socks5-dns",
			Protocol: "socks5",
			Device:   "@6in4",
			Address:  "[2001:db8:9::1]:1080",
			DNS:      "alt",
		},
		{
			Name:     "6in4-https",
			Protocol: "https",
			Device:   "@6in4",
			Address:  "[2001:db8:9::2]:443",
		},
		{
			Name:     "6in4-h2",
			Protocol: "h2",
			Device:   "@6in4",
			Address:  "[2001:db8:9::2]:443",
			Hint:     "ttl,tcp-frag",
		},
		{
			Name:     "6in4-h3",
			Protocol: "http",
			Device:   "@6in4",
			Address:  "[2001:db8:9::2]:443",
			Hint:     "h3,quic-frag",
		},
		{
			Name:     "6in4-cip-h2",
			Protocol: "connect-ip",
			Device:   "@6in4",
			Address:  "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/",
			Hint:     "h2,ttl,tcp-frag",
			TTL:      4,
		},
		{
			Name:     "6in4-cip-h3",
			Protocol: "connect-ip",
			Device:   "@6in4",
			Address:  "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/",
			Hint:     "h3,quic-frag",
		},
		{
			Name:     "http-proxy",
			Protocol: "http",
			Address:  "198.51.100.10:8080",
		},
		{
			Name:     "socks4-proxy",
			Protocol: "socks4",
			Address:  "198.51.100.11:1080",
		},
		{
			Name:     "socks5-proxy",
			Protocol: "socks5",
			Address:  "198.51.100.12:1080",
		},
		{
			Name:     "cip-h2-over-http",
			Protocol: "connect-ip",
			Device:   "@http-proxy",
			Address:  "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/",
			Hint:     "h2,ttl,tcp-frag,tls-frag,insecure",
		},
		{
			Name:     "cip-h2-over-socks4",
			Protocol: "connect-ip",
			Device:   "@socks4-proxy",
			Address:  "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/",
			Hint:     "h2,ttl,w-csum",
		},
		{
			Name:     "cip-h2-over-socks5",
			Protocol: "connect-ip",
			Device:   "@socks5-proxy",
			Address:  "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/",
			Hint:     "h2,ttl,tfo",
		},
		{
			Name:     "cip-h3-over-socks5",
			Protocol: "connect-ip",
			Device:   "@socks5-proxy",
			Address:  "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/",
			Hint:     "h3,quic-frag,quic-ttl,insecure",
		},
		{
			Name:     "socks5-chain",
			Protocol: "socks5",
			Device:   "@6in4-socks5",
			Address:  "198.51.100.20:1080",
			Hint:     "ttl,tcp-frag",
		},
		{
			Name:     "cip-dual",
			Protocol: "connect-ip",
			Address:  "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/",
			DNS:      "doh",
		},
		{
			Name:   "cip-frag",
			Device: "@cip-dual",
			Hint:   "tcp-frag,tls-frag",
		},
		// Invalid references must be rejected without crashing.
		{Name: "bad-missing", Device: "@does-not-exist"},
		{Name: "bad-direct", Device: "@default"},
		{Name: "bad-h3-over-socks4", Protocol: "h3", Device: "@socks4-proxy", Address: "proxy.example.com:443"},
		{Name: "bad-cip-h3-over-http", Protocol: "connect-ip", Device: "@http-proxy", Address: "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/", Hint: "h3"},
		{Name: "bad-nested-tun", Protocol: "6in4", Device: "@6in4", Address: "203.0.113.26"},
		{Name: "cycle-a", Device: "@cycle-b"},
		{Name: "cycle-b", Device: "@cycle-a"},
	})

	// Virtual @outbound devices must never be registered with the host packet monitor.
	for _, dev := range devices {
		if strings.HasPrefix(dev, "@") {
			t.Fatalf("host monitor devices must not contain virtual @device: %v", devices)
		}
	}

	base := GetOutboundByName("6in4")
	doh := GetDNS("doh")
	alt := GetDNS("alt")

	tfoOb := GetOutboundByName("6in4-tfo")
	if tfoOb == nil || !tfoOb.UsesProto41Tunnel() || tfoOb.TunnelBase() != base {
		t.Fatalf("unexpected 6in4-tfo: %+v", tfoOb)
	}
	if tfoOb.PhysicalDevice() != "" {
		t.Fatalf("6in4-tfo PhysicalDevice() = %q, want empty", tfoOb.PhysicalDevice())
	}
	if tfoOb.DNS != doh {
		t.Fatalf("6in4-tfo should inherit DNS from @6in4, got %v want %v", tfoOb.DNS, doh)
	}
	if tfoOb.Hints.IP != IPHintIPv6 || tfoOb.Hints.TCP != TCPHintTFO || tfoOb.Hints.UDP != UDPHintQUIC {
		t.Fatalf("unexpected 6in4-tfo hints: %+v", tfoOb.Hints)
	}

	ttlOb := GetOutboundByName("6in4-ttl")
	if ttlOb == nil || tfoOb.Fallback != ttlOb {
		t.Fatalf("expected 6in4-tfo Fallback -> 6in4-ttl, got %v", tfoOb.Fallback)
	}
	if ttlOb.TTL != 3 || ttlOb.Hints.TCP != (TCPHintTTL|TCPHintFrag) || ttlOb.Hints.QUIC != (QUICHintFrag|QUICHintTTL) {
		t.Fatalf("unexpected 6in4-ttl settings: ttl=%d hints=%+v", ttlOb.TTL, ttlOb.Hints)
	}

	chainOb := GetOutboundByName("6in4-chain")
	if chainOb == nil || chainOb.TunnelBase() != base || chainOb.DNS != alt {
		t.Fatalf("unexpected 6in4-chain: base=%v dns=%v", chainOb.TunnelBase(), chainOb.DNS)
	}
	if chainOb.Hints.TCP != TCPHintWCSUM || chainOb.Hints.TLS != TLSHintFrag {
		t.Fatalf("unexpected 6in4-chain hints: %+v", chainOb.Hints)
	}

	nat64Ob := GetOutboundByName("6in4-nat64")
	if nat64Ob == nil || nat64Ob.Protocol != ProtocolNAT64 || !nat64Ob.UsesProto41Tunnel() || nat64Ob.Hints.IP != IPHintIPv4 {
		t.Fatalf("unexpected 6in4-nat64: %+v", nat64Ob)
	}

	socks4Ob := GetOutboundByName("6in4-socks4")
	if socks4Ob == nil || socks4Ob.Protocol != ProtocolSOCKS4 || !socks4Ob.UsesProto41Tunnel() || !socks4Ob.IsProxyProtocol() {
		t.Fatalf("unexpected 6in4-socks4: %+v", socks4Ob)
	}
	if socks4Ob.DNS != nil {
		t.Fatalf("6in4-socks4 without dns should keep DNS nil for remote resolution, got %v", socks4Ob.DNS)
	}

	socks5Ob := GetOutboundByName("6in4-socks5")
	if socks5Ob == nil || socks5Ob.Protocol != ProtocolSOCKS5 || !socks5Ob.UsesProto41Tunnel() || !socks5Ob.IsProxyProtocol() {
		t.Fatalf("unexpected 6in4-socks5: %+v", socks5Ob)
	}
	if socks5Ob.DNS != nil {
		t.Fatalf("6in4-socks5 without dns should keep DNS nil for remote resolution, got %v", socks5Ob.DNS)
	}

	socks5DNSOb := GetOutboundByName("6in4-socks5-dns")
	if socks5DNSOb == nil || socks5DNSOb.DNS != alt {
		t.Fatalf("6in4-socks5-dns with explicit dns should use alt, got %+v", socks5DNSOb)
	}

	httpsOb := GetOutboundByName("6in4-https")
	if httpsOb == nil || !httpsOb.IsHTTPSProxy() || !httpsOb.UsesProto41Tunnel() {
		t.Fatalf("unexpected 6in4-https: %+v", httpsOb)
	}

	h2Over6in4 := GetOutboundByName("6in4-h2")
	if h2Over6in4 == nil || !h2Over6in4.IsHTTP2Proxy() || h2Over6in4.DeviceOutbound != base || h2Over6in4.TunnelBase() != nil {
		t.Fatalf("unexpected 6in4-h2: %+v", h2Over6in4)
	}
	if h2Over6in4.Hints.TCP != (TCPHintTTL | TCPHintFrag) {
		t.Fatalf("6in4-h2 over tunnel should keep TCP hints, got %#x", h2Over6in4.Hints.TCP)
	}

	h3Over6in4 := GetOutboundByName("6in4-h3")
	if h3Over6in4 == nil || !h3Over6in4.IsHTTP3Proxy() || h3Over6in4.DeviceOutbound != base || h3Over6in4.TunnelBase() != nil {
		t.Fatalf("unexpected 6in4-h3: %+v", h3Over6in4)
	}
	if h3Over6in4.Hints.QUIC != QUICHintFrag {
		t.Fatalf("6in4-h3 over tunnel should keep QUIC hints, got %#x", h3Over6in4.Hints.QUIC)
	}

	cipH2Over6in4 := GetOutboundByName("6in4-cip-h2")
	if cipH2Over6in4 == nil || cipH2Over6in4.Protocol != ProtocolConnectIP || cipH2Over6in4.TunnelBase() != cipH2Over6in4 || cipH2Over6in4.DeviceOutbound != base {
		t.Fatalf("unexpected 6in4-cip-h2: %+v", cipH2Over6in4)
	}
	if cipH2Over6in4.Hints.TCP != (TCPHintTTL|TCPHintFrag) || cipH2Over6in4.Hints.IP != (IPHintIPv4|IPHintIPv6) {
		t.Fatalf("unexpected 6in4-cip-h2 hints: %+v", cipH2Over6in4.Hints)
	}

	cipH3Over6in4 := GetOutboundByName("6in4-cip-h3")
	if cipH3Over6in4 == nil || cipH3Over6in4.Protocol != ProtocolConnectIP || cipH3Over6in4.DeviceOutbound != base || cipH3Over6in4.Hints.QUIC != QUICHintFrag {
		t.Fatalf("unexpected 6in4-cip-h3: %+v", cipH3Over6in4)
	}

	cipOverHTTP := GetOutboundByName("cip-h2-over-http")
	if cipOverHTTP == nil || !cipOverHTTP.ConnectIPUsesHTTP2() || !cipOverHTTP.UsesProxyDevice() {
		t.Fatalf("unexpected cip-h2-over-http: %+v", cipOverHTTP)
	}
	if cipOverHTTP.Hints.TCP != 0 || cipOverHTTP.Hints.TLS != TLSHintInsecure {
		t.Fatalf("cip-h2-over-http must strip packet modification hints over app proxy, got %+v", cipOverHTTP.Hints)
	}

	cipOverSOCKS4 := GetOutboundByName("cip-h2-over-socks4")
	if cipOverSOCKS4 == nil || !cipOverSOCKS4.ConnectIPUsesHTTP2() || cipOverSOCKS4.Hints.TCP != 0 {
		t.Fatalf("unexpected cip-h2-over-socks4: %+v", cipOverSOCKS4)
	}

	cipOverSOCKS5 := GetOutboundByName("cip-h2-over-socks5")
	if cipOverSOCKS5 == nil || !cipOverSOCKS5.ConnectIPUsesHTTP2() || cipOverSOCKS5.Hints.TCP != 0 {
		t.Fatalf("unexpected cip-h2-over-socks5: %+v", cipOverSOCKS5)
	}

	cipH3OverSOCKS5 := GetOutboundByName("cip-h3-over-socks5")
	if cipH3OverSOCKS5 == nil || cipH3OverSOCKS5.Protocol != ProtocolConnectIP || !cipH3OverSOCKS5.UsesProxyDevice() {
		t.Fatalf("unexpected cip-h3-over-socks5: %+v", cipH3OverSOCKS5)
	}
	if cipH3OverSOCKS5.Hints.QUIC != 0 || cipH3OverSOCKS5.Hints.TLS != TLSHintInsecure {
		t.Fatalf("cip-h3-over-socks5 must strip QUIC modification hints over app proxy, got %+v", cipH3OverSOCKS5.Hints)
	}

	socks5Chain := GetOutboundByName("socks5-chain")
	if socks5Chain == nil || !socks5Chain.UsesProxyDevice() || socks5Chain.TunnelBase() != nil || socks5Chain.DNS != nil {
		t.Fatalf("unexpected socks5-chain: %+v", socks5Chain)
	}
	if socks5Chain.Hints.TCP != 0 {
		t.Fatalf("socks5-chain over app proxy must strip TCP modification hints, got %#x", socks5Chain.Hints.TCP)
	}

	cipBase := GetOutboundByName("cip-dual")
	cipFrag := GetOutboundByName("cip-frag")
	if cipFrag == nil || !cipFrag.UsesConnectIPTunnel() || cipFrag.TunnelBase() != cipBase || cipFrag.DNS != doh {
		t.Fatalf("unexpected cip-frag: %+v", cipFrag)
	}
	if cipFrag.Hints.IP != (IPHintIPv4|IPHintIPv6) || cipFrag.Hints.TCP != TCPHintFrag || cipFrag.Hints.TLS != TLSHintFrag {
		t.Fatalf("unexpected cip-frag hints: %+v", cipFrag.Hints)
	}

	for _, bad := range []string{"bad-missing", "bad-direct", "bad-h3-over-socks4", "bad-cip-h3-over-http", "bad-nested-tun", "cycle-a", "cycle-b"} {
		if GetOutboundByName(bad) != nil {
			t.Fatalf("expected invalid outbound %q to be rejected", bad)
		}
	}
}

func TestLoadProfileConcurrentAndNilDefaultOutbound(t *testing.T) {
	prevProfile := DefaultProfile
	prevDefault := DefaultOutbound
	prevOutbounds := outboundsMap
	t.Cleanup(func() {
		DefaultProfile = prevProfile
		DefaultOutbound = prevDefault
		outboundsMap = prevOutbounds
	})

	DefaultOutbound = nil
	outboundsMap = map[string]*Outbound{}
	DefaultProfile = new(Profile)

	dir := t.TempDir()
	profilePath := filepath.Join(dir, "rules.conf")
	content := "pre.example=192.0.2.1\n192.0.2.0/24\n2001:db8::/32\n"
	if err := os.WriteFile(profilePath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	if err := LoadProfile(profilePath); err != nil {
		t.Fatalf("LoadProfile with nil DefaultOutbound failed: %v", err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = DefaultProfile.GetOutbound("pre.example")
					_ = DefaultProfile.GetOutboundByIP([]byte{192, 0, 2, 10})
				}
			}
		}()
	}

	for range 10 {
		if err := LoadProfile(profilePath); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("concurrent LoadProfile failed: %v", err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestConfigureOutboundsBreaksFallbackCycle(t *testing.T) {
	prevProfile := DefaultProfile
	prevDefault := DefaultOutbound
	prevOutbounds := outboundsMap
	t.Cleanup(func() {
		DefaultProfile = prevProfile
		DefaultOutbound = prevDefault
		outboundsMap = prevOutbounds
	})

	ConfigureOutbounds([]OutboundConfig{
		{Name: "a", Fallback: "b"},
		{Name: "b", Fallback: "a"},
	})
	obA := GetOutboundByName("a")
	obB := GetOutboundByName("b")
	if obA == nil || obB == nil {
		t.Fatal("expected outbounds a and b to exist")
	}
	if hasFallbackCycle(obA) || hasFallbackCycle(obB) {
		t.Fatalf("fallback cycle was not broken: a.Fallback=%v b.Fallback=%v", obA.Fallback, obB.Fallback)
	}
}

func TestGetOutboundByIPExclusiveEnd(t *testing.T) {
	ob := &Outbound{Protocol: ProtocolDirect}
	p := new(Profile)
	addProfileRoute(p, "192.0.2.0/24", ob)
	addProfileRoute(p, "2001:db8:1::/48", ob)

	if got := p.GetOutboundByIP([]byte{192, 0, 2, 0}); got != ob {
		t.Fatalf("192.0.2.0 got %v, want ob", got)
	}
	if got := p.GetOutboundByIP([]byte{192, 0, 2, 255}); got != ob {
		t.Fatalf("192.0.2.255 got %v, want ob", got)
	}
	if got := p.GetOutboundByIP([]byte{192, 0, 3, 0}); got == ob {
		t.Fatal("192.0.3.0 (exclusive end) must not match 192.0.2.0/24")
	}
}

func TestCloseOutboundsKeepsClosersAndApplyIsAtomic(t *testing.T) {
	prevProfile := DefaultProfile
	prevDefault := DefaultOutbound
	prevOutbounds := outboundsMap
	prevDNS := dnsMap
	runtimeMu.Lock()
	prevClosers := outboundClose
	outboundClose = nil
	runtimeMu.Unlock()
	t.Cleanup(func() {
		runtimeMu.Lock()
		DefaultOutbound = prevDefault
		outboundsMap = prevOutbounds
		dnsMap = prevDNS
		outboundClose = prevClosers
		runtimeMu.Unlock()
		DefaultProfile = prevProfile
	})

	var calls atomic.Int32
	RegisterOutboundCloser(func() { calls.Add(1) })
	CloseOutbounds()
	CloseOutbounds()
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected closer hook to run twice across CloseOutbounds calls, got %d", got)
	}

	dnsConfigs := []DNSConfig{{Name: "local", Address: "127.0.0.1:53"}}
	outboundConfigs := []OutboundConfig{{Name: "default", Protocol: "direct"}}
	Apply(dnsConfigs, outboundConfigs)
	if GetDefaultOutbound() == nil {
		t.Fatal("expected non-nil default outbound after Apply")
	}

	var (
		wg      sync.WaitGroup
		stop    atomic.Bool
		sawNil  atomic.Bool
	)
	for range 4 {
		wg.Go(func() {
			for !stop.Load() {
				if GetDefaultOutbound() == nil {
					sawNil.Store(true)
				}
				_, _ = DefaultProfile.GetOutbound("example.com")
				_ = GetOutboundByName("default")
				_ = GetDNS("local")
			}
		})
	}
	for range 10 {
		Apply(dnsConfigs, outboundConfigs)
	}
	stop.Store(true)
	wg.Wait()
	if sawNil.Load() {
		t.Fatal("saw nil default outbound during concurrent Apply")
	}

	Reset()
	if GetDefaultOutbound() != nil || GetDNS("local") != nil {
		t.Fatal("expected Reset to clear default outbound and dnsMap")
	}
}

type fakeTunnelEndpoint struct {
	closed atomic.Int32
}

func (f *fakeTunnelEndpoint) DialTCP(context.Context, netip.AddrPort) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (f *fakeTunnelEndpoint) DialTCPWithSender(context.Context, netip.AddrPort, packet.DialConfig) (net.Conn, packet.PacketSender, error) {
	return nil, nil, net.ErrClosed
}
func (f *fakeTunnelEndpoint) DialTCPFastOpen(context.Context, netip.AddrPort, packet.DialConfig, []byte) (net.Conn, int, packet.PacketSender, error) {
	return nil, 0, nil, net.ErrClosed
}
func (f *fakeTunnelEndpoint) DialUDP(netip.AddrPort) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (f *fakeTunnelEndpoint) LocalAddr() netip.Addr { return netip.Addr{} }
func (f *fakeTunnelEndpoint) Close() error          { f.closed.Add(1); return nil }

func TestConfigureOutboundsClearsDefaultWhenOmitted(t *testing.T) {
	prevProfile := DefaultProfile
	prevDefault := DefaultOutbound
	prevOutbounds := outboundsMap
	prevDNS := dnsMap
	t.Cleanup(func() {
		runtimeMu.Lock()
		DefaultOutbound = prevDefault
		outboundsMap = prevOutbounds
		dnsMap = prevDNS
		runtimeMu.Unlock()
		DefaultProfile = prevProfile
	})

	ConfigureOutbounds([]OutboundConfig{{Name: "default", Protocol: "direct"}})
	def := GetDefaultOutbound()
	if def == nil {
		t.Fatal("expected default outbound to be configured")
	}
	ep := &fakeTunnelEndpoint{}
	def.Tunnel = ep

	ConfigureOutbounds([]OutboundConfig{{Name: "other", Protocol: "direct"}})
	if got := GetDefaultOutbound(); got != nil {
		t.Fatalf("expected GetDefaultOutbound() == nil when default omitted, got %+v", got)
	}
	if ep.closed.Load() != 1 {
		t.Fatalf("expected old tunnel Close() to be called once, got %d", ep.closed.Load())
	}
}

func TestTunnelBaseCycleDetectionAndChaining(t *testing.T) {
	tun := &Outbound{Protocol: ProtocolWireGuard}
	d1 := &Outbound{Protocol: ProtocolDirect, DeviceOutbound: tun}
	if got := d1.TunnelBase(); got != tun {
		t.Fatalf("direct->wireguard TunnelBase() = %v, want tun", got)
	}

	// Self-loop
	self := &Outbound{Protocol: ProtocolDirect}
	self.DeviceOutbound = self
	if got := self.TunnelBase(); got != nil {
		t.Fatalf("self-loop TunnelBase() = %v, want nil", got)
	}

	// 2-node cycle
	a := &Outbound{Protocol: ProtocolDirect}
	b := &Outbound{Protocol: ProtocolDirect, DeviceOutbound: a}
	a.DeviceOutbound = b
	if got := a.TunnelBase(); got != nil {
		t.Fatalf("2-node cycle TunnelBase() = %v, want nil", got)
	}

	// Leading node into 2-node cycle (3-node lasso)
	lead := &Outbound{Protocol: ProtocolDirect, DeviceOutbound: a}
	if got := lead.TunnelBase(); got != nil {
		t.Fatalf("lasso cycle TunnelBase() = %v, want nil", got)
	}
}
