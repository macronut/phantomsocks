package config

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/bits"
	"net"
	"slices"
	"sort"
	"strings"

	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/quic"
	"github.com/macronut/phantomsocks/internal/socks5"
	"github.com/macronut/phantomsocks/internal/tunnel"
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
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Listen     string `json:"listen,omitempty"`
	Address    string `json:"address,omitempty"`
	PrivateKey string `json:"privatekey,omitempty"`
	Script     string `json:"script,omitempty"`
}

// TunnelConfig holds tunnel-specific settings for 6in4 and 6to4 outbounds.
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

	Protocol string        `json:"protocol,omitempty"`
	Address  string        `json:"address,omitempty"`
	Tunnel   *TunnelConfig `json:"tunnel,omitempty"`
	Username string        `json:"username,omitempty"`
	Password string        `json:"password,omitempty"`

	Timeout  int    `json:"timeout,omitempty"`
	Fallback string `json:"fallback,omitempty"`
}

const (
	ProtocolDirect   = 0x0
	ProtocolRedirect = 0x1
	ProtocolNAT64    = 0x2
	ProtocolHTTP     = 0x3
	ProtocolHTTPS    = 0x4
	ProtocolSOCKS4   = 0x5
	ProtocolSOCKS5   = 0x6
	Protocol6in4     = 0x7
	Protocol6to4     = 0x8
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
	TCPHintNone      = packet.TCPHintNone
	TCPHintTTL       = packet.TCPHintTTL
	TCPHintWMD5      = packet.TCPHintWMD5
	TCPHintNACK      = packet.TCPHintNACK
	TCPHintWACK      = packet.TCPHintWACK
	TCPHintWCSUM     = packet.TCPHintWCSUM
	TCPHintWSEQ      = packet.TCPHintWSEQ
	TCPHintWTIME     = packet.TCPHintWTIME
	TCPHintOOB       = packet.TCPHintOOB
	TCPHintTFO       = packet.TCPHintTFO
	TCPHintNoTCP     = packet.TCPHintNoTCP
	TCPHintDelay     = packet.TCPHintDelay
	TCPHintReverse   = packet.TCPHintReverse
	TCPHintSAT       = packet.TCPHintSAT
	TCPHintRand      = packet.TCPHintRand
	TCPHintFrag      = packet.TCPHintFrag
	TCPHintKeepAlive = packet.TCPHintKeepAlive
	TCPHintSYNX2     = packet.TCPHintSYNX2
	TCPHintDF        = packet.TCPHintDF

	TCPHintFake   = packet.TCPHintFake
	TCPHintModify = packet.TCPHintModify
)

// UDP transport hint bitmasks.
const (
	UDPHintNone = packet.UDPHintNone
	UDPHintUDP  = packet.UDPHintUDP
	UDPHintQUIC = packet.UDPHintQUIC
	UDPHintZero = packet.UDPHintZero

	UDPHintAllow = packet.UDPHintAllow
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

	Protocol      byte
	Address       string
	Authorization string
	Tunnel        tunnel.Endpoint

	Timeout  uint16
	Fallback *Outbound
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
	case ProtocolHTTPS:
		return "https"
	case ProtocolSOCKS4:
		return "socks4"
	case ProtocolSOCKS5:
		return "socks5"
	case Protocol6in4:
		return "6in4"
	case Protocol6to4:
		return "6to4"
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
	domainMap                  map[string]*Outbound
	minSuffixLen, maxSuffixLen int
	suffixLengths              uint64
	IPv4Ranges                 []ipv4Range
	IPv6Ranges                 []ipv6Range
}

var (
	// DefaultProfile is the active routing profile populated by CreateOutbounds and LoadProfile.
	DefaultProfile *Profile
	// DefaultOutbound is the fallback outbound named "default".
	DefaultOutbound *Outbound

	dnsMap       map[string]*dns.Upstream
	outboundsMap map[string]*Outbound
)

// CreateDNS initializes named upstream DNS instances that outbounds can reference by name.
func CreateDNS(configs []DNSConfig) {
	dnsMap = make(map[string]*dns.Upstream, len(configs))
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
		dnsMap[cfg.Name] = upstream
	}
}

// GetDNS returns the named upstream DNS instance, or nil if not configured.
func GetDNS(name string) *dns.Upstream {
	return dnsMap[name]
}

// GetOutboundByName returns the named outbound, or nil if not configured.
func GetOutboundByName(name string) *Outbound {
	return outboundsMap[name]
}

// AddDNSLie registers a FakeIP mapping from name to outbound.
func AddDNSLie(name string, outbound *Outbound) uint32 {
	return dns.AddLie(name, outbound)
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
	if cfg, ok := p.domainMap[name]; ok {
		return cfg, 0
	}
	if p.maxSuffixLen == 0 {
		return DefaultOutbound, 0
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
		return DefaultOutbound, 0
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

	return DefaultOutbound, 0
}

// GetOutboundByIP resolves the matching outbound for ip using IPv4/IPv6 CIDR ranges.
func (p *Profile) GetOutboundByIP(ip net.IP) *Outbound {
	if ip4 := ip.To4(); ip4 != nil {
		addr := binary.BigEndian.Uint32(ip4)
		n := len(p.IPv4Ranges)
		idx := sort.Search(n, func(i int) bool {
			return p.IPv4Ranges[i].end > addr
		})
		if idx >= 0 && idx < n && addr >= p.IPv4Ranges[idx].start {
			return p.IPv4Ranges[idx].outbound
		}
		return DefaultOutbound
	}

	n := len(p.IPv6Ranges)
	addr := binary.BigEndian.Uint64(ip[:16])
	idx := sort.Search(n, func(i int) bool {
		return p.IPv6Ranges[i].end > addr
	})
	if idx >= 0 && idx < n && addr >= p.IPv6Ranges[idx].start {
		return p.IPv6Ranges[idx].outbound
	}

	return DefaultOutbound
}

// CloseOutbounds shuts down any active tunnel outbounds.
func CloseOutbounds() {
	for _, ob := range outboundsMap {
		if ob != nil && ob.Tunnel != nil {
			_ = ob.Tunnel.Close()
		}
	}
}

// CreateOutbounds initializes outbound routes and starts the connection monitor.
func CreateOutbounds(outbounds []OutboundConfig) []string {
	devices := ConfigureOutbounds(outbounds)
	go packet.Current().StartMonitor(devices)
	return devices
}

// ConfigureOutbounds builds the routes without launching a packet monitor.
func ConfigureOutbounds(outbounds []OutboundConfig) []string {
	CloseOutbounds()
	DefaultProfile = new(Profile)
	outboundsMap = make(map[string]*Outbound)

	backend := packet.Current()
	backendHints := backend.Hints()
	tunnelHints := packet.TunnelHints()

	var devices []string
	for _, cfg := range outbounds {
		isTunnel := cfg.Protocol == "6in4" || cfg.Protocol == "6to4"
		hintMap := backendHints
		if isTunnel {
			hintMap = tunnelHints
		}
		var hints Hints
		for h := range strings.SplitSeq(cfg.Hint, ",") {
			if h == "" {
				continue
			}
			if v, ok := hintMap[h]; ok {
				hints.Merge(v)
			} else {
				slog.Warn("unsupported hint", "hint", h)
			}
		}

		var dnsUpstream *dns.Upstream
		if cfg.DNS != "" {
			if u, ok := dnsMap[cfg.DNS]; ok {
				dnsUpstream = u
			} else if strings.Contains(cfg.DNS, "://") {
				if dnsMap == nil {
					dnsMap = make(map[string]*dns.Upstream)
				}
				if u, err := dns.NewUpstream(cfg.DNS, "", cfg.DNS); err == nil {
					dnsMap[cfg.DNS] = u
					dnsUpstream = u
				} else {
					slog.Warn("invalid dns", "dns", cfg.DNS, "err", err)
				}
			} else {
				slog.Warn("unknown dns", "dns", cfg.DNS)
			}
		}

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

		if cfg.Fallback != "" {
			if fallback, ok := outboundsMap[cfg.Fallback]; ok {
				outbound.Fallback = fallback
			}
		}

		if cfg.Timeout > 0 {
			outbound.Timeout = uint16(cfg.Timeout)
		}

		switch cfg.Protocol {
		case "direct":
			outbound.Protocol = ProtocolDirect
		case "redirect":
			outbound.Protocol = ProtocolRedirect
		case "nat64":
			outbound.Protocol = ProtocolNAT64
		case "http", "https":
			outbound.Protocol = ProtocolHTTP
			if cfg.Protocol == "https" {
				outbound.Protocol = ProtocolHTTPS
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
		}

		outboundsMap[cfg.Name] = outbound

		if !isTunnel && hints.TCP&TCPHintFake != 0 {
			if outbound.Device == "" {
				outbound.Device = backend.DefaultDevice()
			}
			if _, ok := outboundsMap[outbound.Device]; !ok && !slices.Contains(devices, outbound.Device) {
				devices = append(devices, outbound.Device)
			}
		}

		if isTunnel {
			if hints.IP&(IPHintIPv4|IPHintIPv6) == 0 {
				outbound.Hints.IP |= IPHintIPv6
			}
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

	if ob, ok := outboundsMap["default"]; ok {
		DefaultOutbound = ob
	} else {
		slog.Warn("no default outbound")
	}

	return devices
}
