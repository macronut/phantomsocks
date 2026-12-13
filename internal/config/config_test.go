package config

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/masque"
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
			"name": "he-6in4",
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
	ob6in4 := GetOutboundByName("he-6in4")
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
			"tunnel": {
				"uri": "https://tunnel.example.net/",
				"ip4addr": "10.200.0.2/32",
				"private_key": "dGVzdC1rZXk=",
				"public_key": "dGVzdC1wdWI="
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
	if cfgs[9].Tunnel == nil || cfgs[9].Tunnel.IP4Addr != "10.200.0.2/32" || cfgs[9].Tunnel.URI != "https://tunnel.example.net/" || cfgs[9].Tunnel.PrivateKey != "dGVzdC1rZXk=" || cfgs[9].Tunnel.PublicKey != "dGVzdC1wdWI=" {
		t.Fatalf("unexpected cip-v4 Tunnel config: %+v", cfgs[9].Tunnel)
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
