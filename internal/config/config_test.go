package config

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/macronut/phantomsocks/internal/dns"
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
		{Name: "doh", Address: "https://1.1.1.1/dns-query?domain=cloudflare-dns.com"},
		{
			Name:      "multi",
			Address:   "udp://8.8.4.4:53",
			Hint:      "ipv4,multi-query,keep-alive",
			ECS:       "1.2.3.4",
			BadSubnet: "127.0.0.0/8",
			Fallback:  "9.9.9.9",
			Delay:     25,
		},
	})

	CreateOutbounds([]OutboundConfig{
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
	wantHints := dns.HintIPv4 | dns.HintMultiQuery | dns.HintKeepAlive | dns.HintECS | dns.HintBadSubnet | dns.HintFallback4 | dns.HintDelay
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

	CreateOutbounds([]OutboundConfig{
		{Name: "default"},
		{Name: "bogus", Hint: "quic-bogus"},
		{Name: "ack", Hint: "quic-ack"},
		{Name: "both", Hint: "quic-frag,quic-bogus,quic-ack,quic-ttl", TTL: 3, MaxTTL: 64},
		{Name: "tls", Hint: "tls-frag,tls-subfrag,tls-diffver"},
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
	if tlsOb.Hints.TLS != TLSHintRecordFrag {
		t.Fatalf("unexpected TLS hints: got %#x want %#x", tlsOb.Hints.TLS, TLSHintRecordFrag)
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

	CreateOutbounds([]OutboundConfig{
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
