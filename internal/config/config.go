package config

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log/slog"
	"maps"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/quic"
	"github.com/macronut/phantomsocks/internal/socks5"
	"github.com/macronut/phantomsocks/internal/tunnel"
	"github.com/macronut/phantomsocks/internal/wireguard"
)

// DNSConfig describes a reusable upstream DNS server in config.json.
type DNSConfig struct {
	Name      string `json:"name,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Address   string `json:"address,omitempty"`
	Hint      string `json:"hint,omitempty"`
	ECS       string `json:"ecs,omitempty"`
	Domain    string `json:"domain,omitempty"`
	PD        string `json:"pd,omitempty"`
	BadSubnet string `json:"badsubnet,omitempty"`
	Fallback  string `json:"fallback,omitempty"`
	Delay     int    `json:"delay,omitempty"`
}

// InboundConfig describes an inbound listener in config.json.
type InboundConfig struct {
	Username   string        `json:"username,omitempty"`
	Password   string        `json:"password,omitempty"`
	Tunnel     *TunnelConfig `json:"tunnel,omitempty"`
	Name       string        `json:"name,omitempty"`
	Protocol   string        `json:"protocol,omitempty"`
	Listen     string        `json:"listen,omitempty"`
	Address    string        `json:"address,omitempty"`
	MTU        int           `json:"mtu,omitempty"`
	MultiQueue bool          `json:"multiqueue,omitempty"`
	PublicKey  string        `json:"public_key,omitempty"`
	PrivateKey string        `json:"private_key,omitempty"`
	Script     string        `json:"script,omitempty"`
}

func (in InboundConfig) MasqueConfig() masque.ServerConfig {
	return masque.ServerConfig{
		Listen:     in.Listen,
		PublicKey:  in.PublicKey,
		PrivateKey: in.PrivateKey,
		Username:   in.Username,
		Password:   in.Password,
		MTU:        in.MTU,
		Tunnel:     in.Tunnel,
	}
}

// TunnelConfig holds tunnel-specific settings for tunnel protocols.
type TunnelConfig = tunnel.Settings

// OutboundConfig describes an outbound profile in config.json.
type OutboundConfig struct {
	Name   string `json:"name,omitempty"`
	Device string `json:"device,omitempty"`
	DNS    string `json:"dns,omitempty"`
	Hint   string `json:"hint,omitempty"`
	MTU    int    `json:"mtu,omitempty"`
	TTL    int    `json:"ttl,omitempty"`
	MaxTTL int    `json:"maxttl,omitempty"`
	SNI    string `json:"sni,omitempty"`

	Protocol   string        `json:"protocol,omitempty"`
	Address    string        `json:"address,omitempty"`
	Tunnel     *TunnelConfig `json:"tunnel,omitempty"`
	Username   string        `json:"username,omitempty"`
	Password   string        `json:"password,omitempty"`
	PublicKey  string        `json:"public_key,omitempty"`
	PrivateKey string        `json:"private_key,omitempty"`

	Timeout  int    `json:"timeout,omitempty"`
	Fallback string `json:"fallback,omitempty"`
}

const (
	ProtocolDirect    = 0x0 // direct outbound
	ProtocolRedirect  = 0x1 // redirect destination
	ProtocolNAT64     = 0x2 // RFC 6052 / RFC 6146
	ProtocolHTTP      = 0x3 // RFC 9110 §9.3.6 / RFC 9113 §8.5 / RFC 9114 §4.4 / RFC 9298
	ProtocolSOCKS4    = 0x4 // SOCKS4 / SOCKS4a
	ProtocolSOCKS5    = 0x5 // RFC 1928 / RFC 1929
	Protocol6in4      = 0x6 // RFC 4213
	Protocol6to4      = 0x7 // RFC 3056
	ProtocolWireGuard = 0x9
	ProtocolConnectIP = 0x8 // RFC 9484
)

// Hints groups outbound behavior flags by protocol layer.
type Hints = packet.Hints

// IP layer and address-family hint bitmasks.
const (
	IPHintNone   = packet.IPHintNone
	IPHintIPv4   = packet.IPHintIPv4
	IPHintIPv6   = packet.IPHintIPv6
	IPHintFakeIP = packet.IPHintFakeIP
)

// TCP transport, fragmentation, OOB, TFO, and fake-packet injection hint bitmasks.
const (
	TCPHintNone        = packet.TCPHintNone
	TCPHintTTL         = packet.TCPHintTTL
	TCPHintWMD5        = packet.TCPHintWMD5
	TCPHintNACK        = packet.TCPHintNACK
	TCPHintWACK        = packet.TCPHintWACK
	TCPHintWCSUM       = packet.TCPHintWCSUM
	TCPHintWSEQ        = packet.TCPHintWSEQ
	TCPHintWTIME       = packet.TCPHintWTIME
	TCPHintOOB         = packet.TCPHintOOB
	TCPHintTFO         = packet.TCPHintTFO
	TCPHintNoTCP       = packet.TCPHintNoTCP
	TCPHintDelay       = packet.TCPHintDelay
	TCPHintReverse     = packet.TCPHintReverse
	TCPHintSAT         = packet.TCPHintSAT
	TCPHintRand        = packet.TCPHintRand
	TCPHintFrag        = packet.TCPHintFrag
	TCPHintKeepAlive   = packet.TCPHintKeepAlive
	TCPHintSYNX2       = packet.TCPHintSYNX2
	TCPHintDF          = packet.TCPHintDF
	TCPHintOFO         = packet.TCPHintOFO
	TCPHintRandFlow    = packet.TCPHintRandFlow
	TCPHintBadOpt      = packet.TCPHintBadOpt
	TCPHintRace        = packet.TCPHintRace
	TCPHintIPv6AH      = packet.TCPHintIPv6AH
	TCPHintIPv6DestOpt = packet.TCPHintIPv6DestOpt
	TCPHintIPv6PadN    = packet.TCPHintIPv6PadN
	TCPHintIPv6Fake    = packet.TCPHintIPv6Fake

	TCPHintFake   = packet.TCPHintFake
	TCPHintInject = packet.TCPHintInject
	TCPHintModify = packet.TCPHintModify
)

// UDP transport hint bitmasks.
const (
	UDPHintNone          = packet.UDPHintNone
	UDPHintUDP           = packet.UDPHintUDP
	UDPHintQUIC          = packet.UDPHintQUIC
	UDPHintInitZero      = packet.UDPHintInitZero
	UDPHintInitQUIC      = packet.UDPHintInitQUIC
	UDPHintInitDNS       = packet.UDPHintInitDNS
	UDPHintInitSTUN      = packet.UDPHintInitSTUN
	UDPHintInitJunk      = packet.UDPHintInitJunk
	UDPHintTTL           = packet.UDPHintTTL
	UDPHintPadding       = packet.UDPHintPadding
	UDPHintRandKeepalive = packet.UDPHintRandKeepalive

	UDPHintAllow = packet.UDPHintAllow
	UDPHintInit  = packet.UDPHintInit
)

// QUIC transport and Initial-packet rewriting hint bitmasks.
const (
	QUICHintNone    = packet.QUICHintNone
	QUICHintFrag    = packet.QUICHintFrag
	QUICHintTTL     = packet.QUICHintTTL
	QUICHintRand    = packet.QUICHintRand
	QUICHintReverse = packet.QUICHintReverse
	QUICHintBogus   = packet.QUICHintBogus
	QUICHintACK     = packet.QUICHintACK

	QUICHintRewrite = packet.QUICHintRewrite
	QUICHintModify  = packet.QUICHintModify
)

// TLS handshake and record-layer hint bitmasks.
const (
	TLSHintNone     = packet.TLSHintNone
	TLSHintTLS13    = packet.TLSHintTLS13
	TLSHintFrag     = packet.TLSHintFrag
	TLSHintSubFrag  = packet.TLSHintSubFrag
	TLSHintDiffVer  = packet.TLSHintDiffVer
	TLSHintInsecure = packet.TLSHintInsecure
	TLSHintBadFake  = packet.TLSHintBadFake

	TLSHintRecordFrag = packet.TLSHintRecordFrag
)

// HTTP, ALPN, redirect, strip, and fronting hint bitmasks.
const (
	HTTPHintNone     = packet.HTTPHintNone
	HTTPHintHTTPS    = packet.HTTPHintHTTPS
	HTTPHintHTTP2    = packet.HTTPHintHTTP2
	HTTPHintHTTP3    = packet.HTTPHintHTTP3
	HTTPHintMove     = packet.HTTPHintMove
	HTTPHintStrip    = packet.HTTPHintStrip
	HTTPHintFronting = packet.HTTPHintFronting

	HTTPHintALPN = packet.HTTPHintALPN
)

// Outbound holds the compiled runtime settings for an outbound route.
type Outbound struct {
	Device string
	DNS    *dns.Upstream
	Hints  Hints
	MTU    uint16
	TTL    byte
	MaxTTL byte

	Protocol       byte
	Address        string
	Authorization  string
	DeviceOutbound *Outbound
	Tunnel         tunnel.Endpoint

	Timeout  uint16
	Fallback *Outbound
}

// PhysicalDevice returns the OS network interface name for outbound, or "" when
// Device references another outbound via the OpenWrt-style "@<name>" syntax.
func (outbound *Outbound) PhysicalDevice() string {
	if outbound == nil || strings.HasPrefix(outbound.Device, "@") {
		return ""
	}
	return outbound.Device
}

// TunnelBase returns the underlying tunnel outbound (6in4, 6to4, wireguard, or connect-ip)
// whose userspace IP stack outbound directly shares, or nil when outbound uses
// host sockets or sits above an application-layer proxy / outer-transport hop.
func (outbound *Outbound) TunnelBase() *Outbound {
	if outbound == nil {
		return nil
	}
	switch outbound.Protocol {
	case Protocol6in4, Protocol6to4, ProtocolConnectIP, ProtocolWireGuard:
		return outbound
	}
	if outbound.IsHTTP2Proxy() || outbound.IsHTTP3Proxy() || outbound.DeviceOutbound == nil {
		return nil
	}
	slow, fast := outbound, outbound
	for cur := outbound.DeviceOutbound; cur != nil; cur = cur.DeviceOutbound {
		if fast != nil && fast.DeviceOutbound != nil {
			fast = fast.DeviceOutbound.DeviceOutbound
			slow = slow.DeviceOutbound
			if fast == slow {
				return nil
			}
		}
		switch cur.Protocol {
		case Protocol6in4, Protocol6to4, ProtocolConnectIP, ProtocolWireGuard:
			return cur
		case ProtocolDirect:
			continue
		default:
			return nil
		}
	}
	return nil
}

// TunnelEndpoint returns the active tunnel.Endpoint backing outbound, if any.
func (outbound *Outbound) TunnelEndpoint() tunnel.Endpoint {
	if base := outbound.TunnelBase(); base != nil {
		return base.Tunnel
	}
	return nil
}

// UsesTunnel reports whether outbound routes traffic through a userspace tunnel
// (either directly or via an "@<outbound>" device reference).
func (outbound *Outbound) UsesTunnel() bool {
	return outbound.TunnelBase() != nil
}

// UsesProto41Tunnel reports whether outbound is backed by a 6in4 or 6to4 tunnel.
func (outbound *Outbound) UsesProto41Tunnel() bool {
	base := outbound.TunnelBase()
	return base != nil && (base.Protocol == Protocol6in4 || base.Protocol == Protocol6to4)
}

// UsesConnectIPTunnel reports whether outbound is backed by an RFC 9484 connect-ip tunnel.
func (outbound *Outbound) UsesConnectIPTunnel() bool {
	base := outbound.TunnelBase()
	return base != nil && base.Protocol == ProtocolConnectIP
}

// UsesDualStackTunnel identifies tunnels that can carry either address family.
func (outbound *Outbound) UsesDualStackTunnel() bool {
	base := outbound.TunnelBase()
	return base != nil && (base.Protocol == ProtocolConnectIP || base.Protocol == ProtocolWireGuard)
}

// TunnelAcceptsAddr reports whether ip is a valid destination address for outbound's backing tunnel.
func (outbound *Outbound) TunnelAcceptsAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	if outbound.UsesDualStackTunnel() {

		ipHint := outbound.Hints.IP & (IPHintIPv4 | IPHintIPv6)
		if ipHint == 0 {
			return true
		}
		if ip.Is4() {
			return ipHint&IPHintIPv4 != 0
		}
		return ipHint&IPHintIPv6 != 0
	}
	return ip.Is6()
}

// IsProxyProtocol reports whether outbound speaks an upstream proxy handshake protocol.
func (outbound *Outbound) IsProxyProtocol() bool {
	return outbound != nil && (outbound.Protocol == ProtocolHTTP ||
		outbound.Protocol == ProtocolSOCKS4 ||
		outbound.Protocol == ProtocolSOCKS5)
}

// UsesOuterTransport reports whether outbound opens its own outer TCP/UDP transport
// (WireGuard, connect-ip, HTTP/2 proxy, or HTTP/3 proxy), where "@<outbound>" selects the outer hop.
func (outbound *Outbound) UsesOuterTransport() bool {
	return outbound != nil && (outbound.Protocol == ProtocolWireGuard || outbound.Protocol == ProtocolConnectIP ||
		outbound.IsHTTP2Proxy() || outbound.IsHTTP3Proxy())
}

// UsesProxyDevice reports whether outbound's "@<outbound>" device references an
// application-layer proxy outbound (rather than directly sharing a userspace tunnel).
func (outbound *Outbound) UsesProxyDevice() bool {
	return outbound != nil && outbound.Protocol != ProtocolWireGuard && outbound.DeviceOutbound != nil && outbound.DeviceOutbound.IsProxyProtocol()
}

// SupportsOuterUDP reports whether outbound can carry UDP datagrams for an outer
// QUIC / HTTP/3 connection (or SOCKS5 UDP relay).
func (outbound *Outbound) SupportsOuterUDP() bool {
	if outbound == nil {
		return false
	}
	switch outbound.Protocol {
	case ProtocolDirect, ProtocolRedirect, ProtocolNAT64, Protocol6in4, Protocol6to4, ProtocolConnectIP, ProtocolWireGuard, ProtocolSOCKS5:
		return true
	case ProtocolHTTP:
		return outbound.SupportsConnectUDP()
	default:
		return false
	}
}

func protocolName(protocol byte) string {
	switch protocol {
	case ProtocolDirect:
		return "direct"
	case ProtocolRedirect:
		return "redirect"
	case ProtocolNAT64:
		return "nat64"
	case ProtocolHTTP:
		return "http"
	case ProtocolSOCKS4:
		return "socks4"
	case ProtocolSOCKS5:
		return "socks5"
	case Protocol6in4:
		return "6in4"
	case Protocol6to4:
		return "6to4"
	case ProtocolWireGuard:
		return "wireguard"
	case ProtocolConnectIP:
		return "connect-ip"
	default:
		return fmt.Sprintf("unknown(%d)", protocol)
	}
}

// LogValue implements slog.LogValuer to emit a concise, credential-free summary of outbound.
func (outbound *Outbound) LogValue() slog.Value {
	if outbound == nil {
		return slog.StringValue("<nil>")
	}
	attrs := []slog.Attr{
		slog.String("protocol", protocolName(outbound.Protocol)),
	}
	if outbound.Device != "" {
		attrs = append(attrs, slog.String("device", outbound.Device))
	}
	if outbound.Address != "" {
		attrs = append(attrs, slog.String("address", outbound.Address))
	}
	if outbound.DNS != nil {
		attrs = append(attrs, slog.String("dns", outbound.DNS.String()))
	}
	return slog.GroupValue(attrs...)
}

// DialConfig builds the packet-layer TCP dial options for outbound.
func (outbound *Outbound) DialConfig() packet.DialConfig {
	return packet.DialConfig{
		Timeout: outbound.Timeout,
		MaxTTL:  outbound.MaxTTL,
		MTU:     outbound.MTU,
		TCPHint: outbound.Hints.TCP,
	}
}

// IsHTTPSProxy reports whether outbound is a ProtocolHTTP proxy over TLS HTTP/1.1 (hint "https").
func (outbound *Outbound) IsHTTPSProxy() bool {
	return outbound != nil &&
		outbound.Protocol == ProtocolHTTP &&
		outbound.Hints.HTTP&HTTPHintHTTPS != 0 &&
		outbound.Hints.HTTP&(HTTPHintHTTP2|HTTPHintHTTP3) == 0
}

// IsHTTP2Proxy reports whether outbound is a ProtocolHTTP proxy over HTTP/2 (hint "h2").
func (outbound *Outbound) IsHTTP2Proxy() bool {
	return outbound != nil &&
		outbound.Protocol == ProtocolHTTP &&
		outbound.Hints.HTTP&HTTPHintHTTP2 != 0 &&
		outbound.Hints.HTTP&HTTPHintHTTP3 == 0
}

// IsHTTP3Proxy reports whether outbound is a ProtocolHTTP proxy over HTTP/3 (hint "h3").
func (outbound *Outbound) IsHTTP3Proxy() bool {
	return outbound != nil &&
		outbound.Protocol == ProtocolHTTP &&
		outbound.Hints.HTTP&HTTPHintHTTP3 != 0
}

// SupportsConnectUDP reports whether outbound enables RFC 9298 CONNECT-UDP (ProtocolHTTP with udp hint).
func (outbound *Outbound) SupportsConnectUDP() bool {
	return outbound != nil &&
		outbound.Protocol == ProtocolHTTP &&
		outbound.Hints.UDP&UDPHintUDP != 0
}

// ConnectIPUsesHTTP2 reports whether a connect-ip outbound uses HTTP/2 transport.
// When built with -tags quicgo, HTTP/3 is preferred unless hint explicitly selects h2;
// when built without -tags quicgo, HTTP/2 is the default unless hint exclusively requests h3.
func (outbound *Outbound) ConnectIPUsesHTTP2() bool {
	if outbound == nil || outbound.Protocol != ProtocolConnectIP {
		return false
	}
	if masque.ConnectIPHTTP3Supported() {
		return outbound.Hints.HTTP&HTTPHintHTTP2 != 0 && outbound.Hints.HTTP&HTTPHintHTTP3 == 0
	}
	return outbound.Hints.HTTP&HTTPHintHTTP3 == 0 || outbound.Hints.HTTP&HTTPHintHTTP2 != 0
}

// QUICWriteOptions builds quic.WriteOptions corresponding to outbound's QUIC hints and TTL settings.
func (outbound *Outbound) QUICWriteOptions() quic.WriteOptions {
	if outbound == nil {
		return quic.WriteOptions{}
	}
	var fakeTTL int
	if outbound.Hints.QUIC&QUICHintTTL != 0 {
		fakeTTL = int(outbound.TTL)
	}
	return quic.WriteOptions{
		FakeTTL:     fakeTTL,
		RestoreTTL:  int(outbound.MaxTTL),
		Randomize:   outbound.Hints.QUIC&QUICHintRand != 0,
		Reverse:     outbound.Hints.QUIC&QUICHintReverse != 0,
		BogusCrypto: outbound.Hints.QUIC&QUICHintBogus != 0,
		PrefixACK:   outbound.Hints.QUIC&QUICHintACK != 0,
	}
}

type ipv4Range struct {
	start    uint32
	end      uint32
	outbound *Outbound
}

type ipv6Range struct {
	start    uint64
	end      uint64
	outbound *Outbound
}

// Profile maps domains and IP ranges to outbound configurations.
type Profile struct {
	mu                         sync.RWMutex
	domainMap                  map[string]*Outbound
	minSuffixLen, maxSuffixLen int
	suffixLengths              uint64
	IPv4Ranges                 []ipv4Range
	IPv6Ranges                 []ipv6Range
	longIPv6                   map[netip.Prefix]*Outbound
	longIPv6Bits               []int
}

func (p *Profile) clone() *Profile {
	dst := new(Profile)
	if p == nil {
		return dst
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	dst.domainMap = maps.Clone(p.domainMap)
	dst.minSuffixLen = p.minSuffixLen
	dst.maxSuffixLen = p.maxSuffixLen
	dst.suffixLengths = p.suffixLengths
	dst.IPv4Ranges = slices.Clone(p.IPv4Ranges)
	dst.IPv6Ranges = slices.Clone(p.IPv6Ranges)
	dst.longIPv6 = maps.Clone(p.longIPv6)
	dst.longIPv6Bits = slices.Clone(p.longIPv6Bits)
	return dst
}

func (p *Profile) replaceFrom(src *Profile) {
	p.mu.Lock()
	p.domainMap = src.domainMap
	p.minSuffixLen = src.minSuffixLen
	p.maxSuffixLen = src.maxSuffixLen
	p.suffixLengths = src.suffixLengths
	p.IPv4Ranges = src.IPv4Ranges
	p.IPv6Ranges = src.IPv6Ranges
	p.longIPv6 = src.longIPv6
	p.longIPv6Bits = src.longIPv6Bits
	p.mu.Unlock()
}

var (
	// DefaultProfile is the active routing profile populated by CreateOutbounds and LoadProfile.
	DefaultProfile *Profile
	// DefaultOutbound is the fallback outbound named "default".
	DefaultOutbound *Outbound

	// runtimeMu guards DefaultOutbound, outboundsMap, dnsMap, and outboundClose.
	// Lock order: never acquire profileLoadMu, Profile.mu, or call Close() while holding runtimeMu.
	runtimeMu     sync.RWMutex
	profileLoadMu sync.Mutex
	dnsMap        map[string]*dns.Upstream
	outboundsMap  map[string]*Outbound
	outboundClose []func()
)

func hasFallbackCycle(start *Outbound) bool {
	visited := make(map[*Outbound]struct{}, 4)
	for cur := start; cur != nil; cur = cur.Fallback {
		if _, seen := visited[cur]; seen {
			return true
		}
		visited[cur] = struct{}{}
	}
	return false
}

// GetDefaultOutbound safely returns the active fallback outbound.
func GetDefaultOutbound() *Outbound {
	runtimeMu.RLock()
	outbound := DefaultOutbound
	runtimeMu.RUnlock()
	return outbound
}

// RegisterOutboundCloser registers a cleanup callback invoked by CloseOutbounds.
func RegisterOutboundCloser(fn func()) {
	if fn == nil {
		return
	}
	runtimeMu.Lock()
	outboundClose = append(outboundClose, fn)
	runtimeMu.Unlock()
}

func buildDNSMap(configs []DNSConfig) map[string]*dns.Upstream {
	out := make(map[string]*dns.Upstream, len(configs))
	for _, cfg := range configs {
		if cfg.Name == "" {
			continue
		}
		upstream, err := dns.NewUpstreamWithParams(dns.UpstreamParams{
			Name:      cfg.Name,
			Protocol:  cfg.Protocol,
			Address:   cfg.Address,
			Hint:      cfg.Hint,
			ECS:       cfg.ECS,
			Domain:    cfg.Domain,
			PD:        cfg.PD,
			BadSubnet: cfg.BadSubnet,
			Fallback:  cfg.Fallback,
			Delay:     cfg.Delay,
		})
		if err != nil {
			slog.Warn("invalid dns config", "name", cfg.Name, "err", err)
			continue
		}
		out[cfg.Name] = upstream
	}
	return out
}

func closeSnapshots(oldOutbounds map[string]*Outbound, oldDNS map[string]*dns.Upstream, closers []func()) {
	for _, outbound := range oldOutbounds {
		if outbound != nil && outbound.Tunnel != nil {
			_ = outbound.Tunnel.Close()
		}
	}
	for _, fn := range closers {
		fn()
	}
	for _, u := range oldDNS {
		u.Close()
	}
}

func resetDefaultProfile() {
	profileLoadMu.Lock()
	if DefaultProfile == nil {
		DefaultProfile = new(Profile)
	} else {
		DefaultProfile.replaceFrom(new(Profile))
	}
	profileLoadMu.Unlock()
}

// CreateDNS initializes named upstream DNS instances that outbounds can reference by name.
func CreateDNS(configs []DNSConfig) {
	newDNS := buildDNSMap(configs)
	runtimeMu.Lock()
	oldDNS := dnsMap
	dnsMap = newDNS
	runtimeMu.Unlock()
	closeSnapshots(nil, oldDNS, nil)
}

// GetDNS returns the named upstream DNS instance, or nil if not configured.
func GetDNS(name string) *dns.Upstream {
	runtimeMu.RLock()
	u := dnsMap[name]
	runtimeMu.RUnlock()
	return u
}

// GetOutboundByName returns the named outbound, or nil if not configured.
func GetOutboundByName(name string) *Outbound {
	runtimeMu.RLock()
	outbound := outboundsMap[name]
	runtimeMu.RUnlock()
	return outbound
}

// AddDNSLie registers a pinned (non-expiring) FakeIP mapping from name to outbound.
func AddDNSLie(name string, outbound *Outbound) uint32 {
	return dns.AddLie(name, outbound)
}

// AddDNSLieWithTTL registers a dynamic FakeIP mapping from name to outbound with the given DNS TTL (seconds).
func AddDNSLieWithTTL(name string, outbound *Outbound, ttl uint32) uint32 {
	return dns.AddLieWithTTL(name, outbound, ttl)
}

// GetDNSLie looks up a FakeIP mapping by index.
func GetDNSLie(index int) (string, *Outbound, bool) {
	lie, ok := dns.GetLie(index)
	if !ok {
		return "", nil, false
	}
	outbound, _ := lie.Target.(*Outbound)
	return lie.Name, outbound, true
}

func domainRuleLimit(name string) int {
	if strings.HasPrefix(name, ".") {
		return 64 // Includes the leading dot.
	}
	return 255
}

// setDomain keeps the suffix bounds in sync, including aliases and explicit nil rules.
func (p *Profile) setDomain(name string, outbound *Outbound) {
	if len(name) > domainRuleLimit(name) {
		return
	}
	if p.domainMap == nil {
		p.domainMap = make(map[string]*Outbound)
	}
	p.domainMap[name] = outbound
	if strings.HasPrefix(name, ".") {
		if p.minSuffixLen == 0 || len(name) < p.minSuffixLen {
			p.minSuffixLen = len(name)
		}
		p.maxSuffixLen = max(p.maxSuffixLen, len(name))
		p.suffixLengths |= uint64(1) << (len(name) - 1)
	}
}

func (p *Profile) possibleSuffixLength(n int) bool {
	return n > 0 && p.suffixLengths&(uint64(1)<<(n-1)) != 0
}

// GetOutbound resolves the matching outbound for name using exact or suffix subdomain lookup.
func (p *Profile) GetOutbound(name string) (*Outbound, int) {
	if p == nil {
		return GetDefaultOutbound(), 0
	}
	p.mu.RLock()
	defer p.mu.RUnlock()

	if cfg, ok := p.domainMap[name]; ok {
		return cfg, 0
	}
	if p.maxSuffixLen == 0 {
		return GetDefaultOutbound(), 0
	}

	// Visit only configured lengths, longest first. Dense masks are
	// cheaper to search by label boundary in the loop below.
	mask := p.suffixLengths & ((uint64(1) << len(name)) - 1)
	if bits.OnesCount64(mask) <= 8 {
		for mask != 0 {
			n := bits.Len64(mask)
			mask &^= uint64(1) << (n - 1)
			pos := len(name) - n
			if name[pos] == '.' {
				if cfg, ok := p.domainMap[name[pos:]]; ok {
					return cfg, pos
				}
			}
		}
		return GetDefaultOutbound(), 0
	}
	offset := max(0, len(name)-p.maxSuffixLen)
	for offset < len(name) {
		off := strings.IndexByte(name[offset:], '.')
		if off == -1 {
			break
		}
		offset += off
		remaining := len(name) - offset
		if remaining < p.minSuffixLen {
			break // All later suffixes are shorter.
		}
		if p.possibleSuffixLength(remaining) {
			if cfg, ok := p.domainMap[name[offset:]]; ok {
				return cfg, offset
			}
		}
		offset++
	}

	return GetDefaultOutbound(), 0
}

// GetOutboundByIP resolves the matching outbound for ip using IPv4/IPv6 CIDR ranges.
func (p *Profile) GetOutboundByIP(ip net.IP) *Outbound {
	if p == nil {
		return GetDefaultOutbound()
	}
	p.mu.RLock()
	defer p.mu.RUnlock()

	if ip4 := ip.To4(); ip4 != nil {
		addr := binary.BigEndian.Uint32(ip4)
		idx := sort.Search(len(p.IPv4Ranges), func(i int) bool {
			return p.IPv4Ranges[i].end > addr
		})
		if idx < len(p.IPv4Ranges) && addr >= p.IPv4Ranges[idx].start {
			return p.IPv4Ranges[idx].outbound
		}
		return GetDefaultOutbound()
	}

	if len(ip) != net.IPv6len {
		return GetDefaultOutbound()
	}
	if len(p.longIPv6Bits) > 0 {
		addr := netip.AddrFrom16([16]byte(ip))
		for _, bits := range p.longIPv6Bits {
			if outbound, ok := p.longIPv6[netip.PrefixFrom(addr, bits).Masked()]; ok {
				return outbound
			}
		}
	}
	addr := binary.BigEndian.Uint64(ip[:16])
	idx := sort.Search(len(p.IPv6Ranges), func(i int) bool {
		return p.IPv6Ranges[i].end > addr
	})
	if idx < len(p.IPv6Ranges) && addr >= p.IPv6Ranges[idx].start {
		return p.IPv6Ranges[idx].outbound
	}

	return GetDefaultOutbound()
}

// CloseOutbounds shuts down any active tunnel or proxy outbounds while keeping
// package-level closer hooks registered for subsequent restarts or reloads.
func CloseOutbounds() {
	runtimeMu.RLock()
	oldOutbounds := maps.Clone(outboundsMap)
	closers := slices.Clone(outboundClose)
	runtimeMu.RUnlock()
	closeSnapshots(oldOutbounds, nil, closers)
}

// Reset shuts down active outbounds and clears all global DNS, outbound, and
// profile routing state so a host process (such as Android) can cleanly restart.
func Reset() {
	runtimeMu.Lock()
	oldOutbounds := outboundsMap
	oldDNS := dnsMap
	closers := slices.Clone(outboundClose)
	DefaultOutbound = nil
	outboundsMap = nil
	dnsMap = nil
	runtimeMu.Unlock()

	resetDefaultProfile()
	dns.Reset()
	closeSnapshots(oldOutbounds, oldDNS, closers)
}

// ResetProfile clears loaded routing rules and DNS cache/FakeIP mappings while
// preserving configured DNS upstreams and outbounds for hot rule reloads.
func ResetProfile() {
	resetDefaultProfile()
	dns.Reset()
}

// CreateOutbounds initializes outbound routes and starts the connection monitor.
func CreateOutbounds(outbounds []OutboundConfig) []string {
	devices := ConfigureOutbounds(outbounds)
	go packet.Current().StartMonitor(devices)
	return devices
}

func parseOutboundHints(raw string, hintMap map[string]Hints) Hints {
	var hints Hints
	for h := range strings.SplitSeq(raw, ",") {
		if h == "" {
			continue
		}
		if v, ok := hintMap[h]; ok {
			hints.Merge(v)
		} else {
			slog.Warn("unsupported hint", "hint", h)
		}
	}
	return hints
}

func resolveOutboundDNS(raw string, dnsLookup, inlineDNS map[string]*dns.Upstream) *dns.Upstream {
	if raw == "" {
		return nil
	}
	if u, ok := dnsLookup[raw]; ok {
		return u
	}
	if strings.Contains(raw, "://") {
		if u, err := dns.NewUpstream(raw, "", raw); err == nil {
			dnsLookup[raw] = u
			inlineDNS[raw] = u
			return u
		} else {
			slog.Warn("invalid dns", "dns", raw, "err", err)
		}
		return nil
	}
	slog.Warn("unknown dns", "dns", raw)
	return nil
}

func applyBasicProtocol(cfg OutboundConfig, outbound *Outbound) {
	switch cfg.Protocol {
	case "", "direct":
		outbound.Protocol = ProtocolDirect
	case "redirect":
		outbound.Protocol = ProtocolRedirect
	case "nat64":
		outbound.Protocol = ProtocolNAT64
	case "http", "https", "http2", "h2", "http3", "h3":
		outbound.Protocol = ProtocolHTTP
		switch cfg.Protocol {
		case "https":
			if outbound.Hints.HTTP&(HTTPHintHTTPS|HTTPHintHTTP2|HTTPHintHTTP3) == 0 {
				outbound.Hints.HTTP |= HTTPHintHTTPS
			}
		case "http2", "h2":
			if outbound.Hints.HTTP&(HTTPHintHTTP2|HTTPHintHTTP3) == 0 {
				outbound.Hints.HTTP |= HTTPHintHTTP2
			}
		case "http3", "h3":
			outbound.Hints.HTTP |= HTTPHintHTTP3
		}
		if cfg.Username != "" || cfg.Password != "" {
			outbound.Authorization = "Basic " + base64.StdEncoding.EncodeToString(
				fmt.Appendf(nil, "%s:%s", cfg.Username, cfg.Password),
			)
		}
	case "socks4":
		outbound.Protocol = ProtocolSOCKS4
	case "socks5", "socks":
		outbound.Protocol = ProtocolSOCKS5
		if auth, err := socks5.EncodeAuth(cfg.Username, cfg.Password); err != nil {
			slog.Warn("invalid socks5 credentials, ignoring", "outbound", cfg.Name, "err", err)
		} else {
			outbound.Authorization = auth
		}
	}
}

func newBaseOutbound(cfg OutboundConfig, dnsUpstream *dns.Upstream, hints Hints) *Outbound {
	outbound := &Outbound{
		Device:  cfg.Device,
		DNS:     dnsUpstream,
		Hints:   hints,
		MTU:     uint16(cfg.MTU),
		TTL:     byte(cfg.TTL),
		MaxTTL:  byte(cfg.MaxTTL),
		Address: cfg.Address,
		Timeout: 65535,
	}
	if cfg.Timeout > 0 {
		outbound.Timeout = uint16(cfg.Timeout)
	}
	return outbound
}

// OuterUDPDialer is installed by the proxy package to avoid a config import cycle.
var OuterUDPDialer func(*Outbound, string, int, time.Time) (net.Conn, error)

func initWireGuardOutbound(cfg OutboundConfig, outbound *Outbound) {
	outbound.Protocol = ProtocolWireGuard
	outbound.Hints.UDP |= UDPHintUDP
	if cfg.Tunnel != nil && outbound.Hints.IP&(IPHintIPv4|IPHintIPv6) == 0 {
		if cfg.Tunnel.IP4Addr != "" {
			outbound.Hints.IP |= IPHintIPv4
		}
		if cfg.Tunnel.IP6Addr != "" {
			outbound.Hints.IP |= IPHintIPv6
		}
	}
	var dial wireguard.DialUDP
	if target := outbound.DeviceOutbound; target != nil {
		dial = func(host string, port int) (net.Conn, error) {
			if OuterUDPDialer == nil {
				return nil, fmt.Errorf("UDP dialer not initialized")
			}
			return OuterUDPDialer(target, host, port, time.Now().Add(time.Duration(outbound.Timeout)*time.Millisecond))
		}
	}
	ep, err := wireguard.NewOutboundVia(tunnel.Config{
		Name:       cfg.Name,
		Device:     cfg.Device,
		Peer:       cfg.Address,
		MTU:        cfg.MTU,
		PublicKey:  cfg.PublicKey,
		PrivateKey: cfg.PrivateKey,
		Settings:   cfg.Tunnel,
		Hints:      outbound.Hints,
		TTL:        int(outbound.TTL),
		RestoreTTL: int(outbound.MaxTTL),
		SNI:        cfg.SNI,
	}, dial)
	if err != nil {
		slog.Error("init wireguard outbound failed", "outbound", cfg.Name, "err", err)
	} else {
		outbound.Tunnel = ep
	}
}

func initConnectIPOutbound(cfg OutboundConfig, outbound *Outbound, backend packet.Backend) {
	outbound.Protocol = ProtocolConnectIP
	if cfg.Username != "" || cfg.Password != "" {
		outbound.Authorization = "Basic " + base64.StdEncoding.EncodeToString(
			fmt.Appendf(nil, "%s:%s", cfg.Username, cfg.Password),
		)
	}
	hints := outbound.Hints
	useHTTP2 := outbound.ConnectIPUsesHTTP2()
	if useHTTP2 && hints.TCP&TCPHintInject != 0 && outbound.Device == "" {
		outbound.Device = backend.DefaultDevice()
	}
	reqIPv4 := hints.IP&IPHintIPv4 != 0
	reqIPv6 := hints.IP&IPHintIPv6 != 0
	if !reqIPv4 && !reqIPv6 {
		has4 := cfg.Tunnel != nil && strings.TrimSpace(cfg.Tunnel.IP4Addr) != ""
		has6 := cfg.Tunnel != nil && strings.TrimSpace(cfg.Tunnel.IP6Addr) != ""
		switch {
		case has4 && !has6:
			reqIPv4 = true
		case has6 && !has4:
			reqIPv6 = true
		default:
			reqIPv4 = true
			reqIPv6 = true
		}
		if reqIPv4 {
			outbound.Hints.IP |= IPHintIPv4
		}
		if reqIPv6 {
			outbound.Hints.IP |= IPHintIPv6
		}
	}
	var timeout time.Duration
	if cfg.Timeout > 0 {
		timeout = time.Millisecond * time.Duration(cfg.Timeout)
	}
	ep, err := masque.NewConnectIP(masque.ConnectIPConfig{
		Name:          cfg.Name,
		Address:       cfg.Address,
		SNI:           cfg.SNI,
		Device:        outbound.Device,
		MTU:           cfg.MTU,
		Authorization: outbound.Authorization,
		PublicKey:     cfg.PublicKey,
		PrivateKey:    cfg.PrivateKey,
		Insecure:      hints.TLS&TLSHintInsecure != 0,
		HTTP2:         hints.HTTP&HTTPHintHTTP2 != 0,
		HTTP3:         hints.HTTP&HTTPHintHTTP3 != 0,
		IPv4:          reqIPv4,
		IPv6:          reqIPv6,
		KeepAlive:     hints.TCP&TCPHintKeepAlive != 0,
		Timeout:       timeout,
		QUICOptions:   outbound.QUICWriteOptions(),
		QUICFragment:  hints.QUIC&QUICHintFrag != 0,
		OuterTCP: masque.OuterTCPConfig{
			Device:  outbound.Device,
			MTU:     outbound.MTU,
			TTL:     outbound.TTL,
			MaxTTL:  outbound.MaxTTL,
			Timeout: outbound.Timeout,
			TCPHint: outbound.Hints.TCP,
			TLSHint: outbound.Hints.TLS,
		},
		Settings: cfg.Tunnel,
	})
	if err != nil {
		slog.Error("init connect-ip outbound failed", "outbound", cfg.Name, "err", err)
	} else {
		outbound.Tunnel = ep
	}
}

// Apply atomically replaces DNS upstreams and outbounds with newly built
// snapshots, then resets routing state and closes the previous resources.
func Apply(dnsConfigs []DNSConfig, outbounds []OutboundConfig) []string {
	newDNS := buildDNSMap(dnsConfigs)
	newOutbounds, newDefault, _, devices := buildOutbounds(outbounds, newDNS)
	if newDefault == nil {
		slog.Warn("no default outbound")
	}

	runtimeMu.Lock()
	oldOutbounds := outboundsMap
	oldDNS := dnsMap
	closers := slices.Clone(outboundClose)
	dnsMap = newDNS
	outboundsMap = newOutbounds
	DefaultOutbound = newDefault
	runtimeMu.Unlock()

	resetDefaultProfile()
	dns.Reset()
	closeSnapshots(oldOutbounds, oldDNS, closers)
	return devices
}

// ConfigureOutbounds builds the routes without launching a packet monitor.
func ConfigureOutbounds(outbounds []OutboundConfig) []string {
	runtimeMu.RLock()
	dnsCopy := maps.Clone(dnsMap)
	runtimeMu.RUnlock()
	if dnsCopy == nil {
		dnsCopy = make(map[string]*dns.Upstream)
	}

	newOutbounds, newDefault, inlineDNS, devices := buildOutbounds(outbounds, dnsCopy)
	if newDefault == nil {
		slog.Warn("no default outbound")
	}

	runtimeMu.Lock()
	oldOutbounds := outboundsMap
	closers := slices.Clone(outboundClose)
	if len(inlineDNS) > 0 {
		if dnsMap == nil {
			dnsMap = make(map[string]*dns.Upstream, len(inlineDNS))
		}
		maps.Copy(dnsMap, inlineDNS)
	}
	outboundsMap = newOutbounds
	DefaultOutbound = newDefault
	runtimeMu.Unlock()

	resetDefaultProfile()
	closeSnapshots(oldOutbounds, nil, closers)
	return devices
}

func buildOutbounds(outbounds []OutboundConfig, dnsLookup map[string]*dns.Upstream) (map[string]*Outbound, *Outbound, map[string]*dns.Upstream, []string) {
	if dnsLookup == nil {
		dnsLookup = make(map[string]*dns.Upstream)
	}
	built := make(map[string]*Outbound)
	inlineDNS := make(map[string]*dns.Upstream)

	backend := packet.Current()
	backendHints := backend.Hints()
	tunnelHints := packet.TunnelHints()
	connectIPHints := packet.ConnectIPHints()
	proxyDeviceHints := packet.ProxyDeviceHints()

	var (
		devices     []string
		deferredRef []OutboundConfig
	)

	// Pass 1: build concrete outbounds (non-"@<name>" device).
	for _, cfg := range outbounds {
		if strings.HasPrefix(cfg.Device, "@") {
			deferredRef = append(deferredRef, cfg)
			continue
		}

		isProto41Tunnel := cfg.Protocol == "6in4" || cfg.Protocol == "6to4"
		isConnectIP := cfg.Protocol == "connect-ip"
		isWG := cfg.Protocol == "wireguard"
		isTunnel := isProto41Tunnel || isConnectIP || isWG
		hintMap := backendHints
		if isProto41Tunnel {
			hintMap = tunnelHints
		} else if isWG {
			hintMap = wireguard.Hints()
		} else if isConnectIP {
			hintMap = connectIPHints
		}

		hints := parseOutboundHints(cfg.Hint, hintMap)
		outbound := newBaseOutbound(cfg, resolveOutboundDNS(cfg.DNS, dnsLookup, inlineDNS), hints)

		switch cfg.Protocol {
		case "6in4", "6to4":
			if cfg.Protocol == "6in4" {
				outbound.Protocol = Protocol6in4
			} else {
				outbound.Protocol = Protocol6to4
			}
			if outbound.Device == "" {
				outbound.Device = backend.DefaultDevice()
			}
			ep, err := tunnel.New(tunnel.Config{
				Name:     cfg.Name,
				Protocol: cfg.Protocol,
				Device:   outbound.Device,
				Peer:     cfg.Address,
				MTU:      cfg.MTU,
				Settings: cfg.Tunnel,
			})
			if err != nil {
				slog.Error("init tunnel outbound failed", "outbound", cfg.Name, "protocol", cfg.Protocol, "err", err)
			} else {
				outbound.Tunnel = ep
			}
		case "wireguard":
			initWireGuardOutbound(cfg, outbound)
		case "connect-ip":
			initConnectIPOutbound(cfg, outbound, backend)
		default:
			applyBasicProtocol(cfg, outbound)
		}

		built[cfg.Name] = outbound

		usesHostTCPFake := !isTunnel || outbound.ConnectIPUsesHTTP2()
		if usesHostTCPFake && hints.TCP&(TCPHintInject|TCPHintRandFlow) != 0 {
			if outbound.Device == "" {
				outbound.Device = backend.DefaultDevice()
			}
			if _, ok := built[outbound.Device]; !ok && !slices.Contains(devices, outbound.Device) {
				devices = append(devices, outbound.Device)
			}
		}

		if isProto41Tunnel {
			if hints.IP&(IPHintIPv4|IPHintIPv6) == 0 {
				outbound.Hints.IP |= IPHintIPv6
			}
			continue
		}
		if isConnectIP || isWG {
			continue
		}

		if outbound.Device != "" && hints.IP&(IPHintIPv4|IPHintIPv6) == 0 {
			if ip6, _ := netutil.GetLocalTCPAddr(outbound.Device, true); ip6 != nil {
				outbound.Hints.IP |= IPHintIPv6
			}
			if ip4, _ := netutil.GetLocalTCPAddr(outbound.Device, false); ip4 != nil {
				outbound.Hints.IP |= IPHintIPv4
			}
		}

		if hints.IP&(IPHintIPv4|IPHintIPv6) == 0 {
			outbound.Hints.IP |= IPHintIPv4
		}
	}

	// Pass 2: resolve OpenWrt-style "@<outbound>" virtual-device references (order-independent).
	if len(deferredRef) > 0 {
		refByName := make(map[string]OutboundConfig, len(deferredRef))
		for _, cfg := range deferredRef {
			refByName[cfg.Name] = cfg
		}
		resolving := make(map[string]bool, len(deferredRef))
		failed := make(map[string]bool, len(deferredRef))
		var resolveRef func(cfg OutboundConfig) *Outbound
		resolveRef = func(cfg OutboundConfig) *Outbound {
			if existing, ok := built[cfg.Name]; ok {
				return existing
			}
			if failed[cfg.Name] {
				return nil
			}
			if resolving[cfg.Name] {
				slog.Error("cyclic outbound device reference", "outbound", cfg.Name, "device", cfg.Device)
				failed[cfg.Name] = true
				return nil
			}
			resolving[cfg.Name] = true
			defer delete(resolving, cfg.Name)

			targetName := strings.TrimPrefix(cfg.Device, "@")
			target := built[targetName]
			if target == nil {
				if nextCfg, ok := refByName[targetName]; ok {
					target = resolveRef(nextCfg)
					if target == nil {
						failed[cfg.Name] = true
						return nil
					}
				}
			}
			if target == nil {
				slog.Error("unknown outbound device reference", "outbound", cfg.Name, "device", cfg.Device)
				failed[cfg.Name] = true
				return nil
			}

			if cfg.Protocol == "6in4" || cfg.Protocol == "6to4" {
				slog.Error("tunnel protocol cannot use @outbound device reference", "outbound", cfg.Name, "protocol", cfg.Protocol, "device", cfg.Device)
				failed[cfg.Name] = true
				return nil
			}

			// Only physical NICs (Pass 1) and tunnel targets allow packet modification hints.
			isTunnelTarget := target.Protocol == Protocol6in4 ||
				target.Protocol == Protocol6to4 ||
				target.Protocol == ProtocolConnectIP || target.Protocol == ProtocolWireGuard ||
				(target.Protocol == ProtocolDirect && target.UsesTunnel())

			var hintMap map[string]Hints
			switch {
			case cfg.Protocol == "wireguard":
				hintMap = wireguard.Hints()
			case !isTunnelTarget:
				hintMap = proxyDeviceHints
			case cfg.Protocol == "connect-ip":
				hintMap = connectIPHints
			default:
				hintMap = tunnelHints
			}
			hints := parseOutboundHints(cfg.Hint, hintMap)

			outbound := newBaseOutbound(cfg, resolveOutboundDNS(cfg.DNS, dnsLookup, inlineDNS), hints)
			outbound.DeviceOutbound = target
			if cfg.Protocol == "wireguard" {
				outbound.Protocol = ProtocolWireGuard
			} else if cfg.Protocol == "connect-ip" {
				outbound.Protocol = ProtocolConnectIP
			} else {
				applyBasicProtocol(cfg, outbound)
			}

			if outbound.UsesOuterTransport() {
				needsUDP := outbound.Protocol == ProtocolWireGuard || outbound.IsHTTP3Proxy() || (outbound.Protocol == ProtocolConnectIP && !outbound.ConnectIPUsesHTTP2())
				if needsUDP && !target.SupportsOuterUDP() {
					slog.Error("UDP/QUIC outbound device reference requires a UDP-capable target", "outbound", cfg.Name, "protocol", cfg.Protocol, "device", cfg.Device)
					failed[cfg.Name] = true
					return nil
				}
				if outbound.Protocol == ProtocolWireGuard {
					initWireGuardOutbound(cfg, outbound)
				} else if outbound.Protocol == ProtocolConnectIP {
					initConnectIPOutbound(cfg, outbound, backend)
				}
			} else {
				sharedTunnel := outbound.TunnelBase()
				if sharedTunnel == nil && !(outbound.IsProxyProtocol() && target.IsProxyProtocol()) {
					slog.Error("outbound device reference requires a tunnel target (or proxy target for proxy chaining)", "outbound", cfg.Name, "device", cfg.Device)
					failed[cfg.Name] = true
					return nil
				}
			}

			// Inherit DNS from the referenced chain when omitted, except for
			// SOCKS4/SOCKS5 where omitting dns preserves remote domain resolution.
			if outbound.DNS == nil && outbound.Protocol != ProtocolSOCKS4 && outbound.Protocol != ProtocolSOCKS5 {
				if target.DNS != nil {
					outbound.DNS = target.DNS
				} else if base := target.TunnelBase(); base != nil {
					outbound.DNS = base.DNS
				}
			}

			if outbound.Protocol != ProtocolConnectIP && outbound.Hints.IP&(IPHintIPv4|IPHintIPv6) == 0 {
				if sharedTunnel := outbound.TunnelBase(); sharedTunnel != nil {
					switch {
					case outbound.Protocol == ProtocolNAT64:
						outbound.Hints.IP |= IPHintIPv4
					case sharedTunnel.Protocol == Protocol6in4 || sharedTunnel.Protocol == Protocol6to4:
						outbound.Hints.IP |= IPHintIPv6
					case sharedTunnel.UsesDualStackTunnel():
						outbound.Hints.IP |= sharedTunnel.Hints.IP & (IPHintIPv4 | IPHintIPv6)
					}
				} else {
					outbound.Hints.IP |= IPHintIPv4
				}
			}

			built[cfg.Name] = outbound
			return outbound
		}

		for _, cfg := range deferredRef {
			resolveRef(cfg)
		}
	}

	// Pass 3: wire Fallback references (order-independent across concrete and @device outbounds).
	for _, cfg := range outbounds {
		if cfg.Fallback == "" {
			continue
		}
		outbound, ok := built[cfg.Name]
		if !ok || outbound == nil {
			continue
		}
		fallback, ok := built[cfg.Fallback]
		if !ok || fallback == outbound {
			continue
		}
		outbound.Fallback = fallback
		if hasFallbackCycle(outbound) {
			slog.Warn("breaking cyclic outbound fallback", "outbound", cfg.Name, "fallback", cfg.Fallback)
			outbound.Fallback = nil
		}
	}

	return built, built["default"], inlineDNS, devices
}
