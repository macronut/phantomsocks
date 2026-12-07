//go:build tunnel

package tunnel

import (
	"fmt"
	"net/netip"
)

// DefaultSixToFourRelay is the RFC 3068 6to4 relay anycast IPv4 address.
var DefaultSixToFourRelay = netip.MustParseAddr("192.88.99.1")

// IsPublicIPv4 reports whether ip is a global unicast, non-private IPv4 address.
func IsPublicIPv4(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// ParseSixToFourRelay parses an optional 6to4 relay IPv4 address, defaulting to 192.88.99.1.
func ParseSixToFourRelay(text string) (netip.Addr, error) {
	if text == "" {
		return DefaultSixToFourRelay, nil
	}
	ip, err := netip.ParseAddr(text)
	if err != nil || !IsPublicIPv4(ip) {
		return netip.Addr{}, fmt.Errorf("6to4 relay address must be a public IPv4 address or %s", DefaultSixToFourRelay)
	}
	return ip, nil
}

// SixToFourEmbeddedIPv4 extracts the embedded IPv4 address from a 2002::/16 IPv6 address.
func SixToFourEmbeddedIPv4(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	raw := ip.As16()
	if raw[0] != 0x20 || raw[1] != 0x02 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(raw[2:6])), true
}

// SixToFourAddress derives the default 2002:V4ADDR::1 IPv6 address for a public IPv4 address.
func SixToFourAddress(ip netip.Addr) netip.Addr {
	var raw [16]byte
	raw[0], raw[1], raw[15] = 0x20, 0x02, 1
	copy(raw[2:6], ip.AsSlice())
	return netip.AddrFrom16(raw)
}

// IsGlobalUnicastIPv6 reports whether ip is a usable global unicast IPv6 address for 6to4.
func IsGlobalUnicastIPv6(ip netip.Addr) bool {
	if !isTunnelIPv6(ip) || ip.IsPrivate() {
		return false
	}
	raw := ip.As16()
	// Reject IPv4-compatible/mapped space (::/16) and obsolete site-local (fec0::/10).
	return (raw[0] != 0 || raw[1] != 0) && !(raw[0] == 0xfe && raw[1]&0xc0 == 0xc0)
}

// SixToFourConfig holds validated addressing for an active 6to4 tunnel instance.
type SixToFourConfig struct {
	Local netip.Addr
	Inner netip.Addr
	Relay netip.Addr
}

// ParseSixToFourConfig validates static 6to4 endpoints and derives the inner IPv6 address if omitted.
func ParseSixToFourConfig(localText, relayText, innerText string) (*SixToFourConfig, error) {
	local, err := netip.ParseAddr(localText)
	if err != nil || !IsPublicIPv4(local) {
		return nil, fmt.Errorf("6to4 requires a usable public outer IPv4 address")
	}
	cfg := &SixToFourConfig{Local: local, Inner: SixToFourAddress(local)}
	if innerText != "" {
		inner, err := ParseTunnelIPv6(innerText)
		embedded, ok := SixToFourEmbeddedIPv4(inner)
		if err != nil || !ok || embedded != local {
			return nil, fmt.Errorf("6to4 ip6addr must be within %s", netip.PrefixFrom(cfg.Inner, 48).Masked())
		}
		cfg.Inner = inner
	}
	relay, err := ParseSixToFourRelay(relayText)
	if err != nil {
		return nil, err
	}
	if relay == local {
		return nil, fmt.Errorf("6to4 relay address must differ from local IPv4 address")
	}
	cfg.Relay = relay
	return cfg, nil
}

// Destination computes the outer IPv4 destination for an inner IPv6 destination address.
func (c *SixToFourConfig) Destination(ip netip.Addr) (netip.Addr, error) {
	if !IsGlobalUnicastIPv6(ip) {
		return netip.Addr{}, fmt.Errorf("6to4 requires a global unicast IPv6 destination")
	}
	if embedded, ok := SixToFourEmbeddedIPv4(ip); ok {
		if !IsPublicIPv4(embedded) || embedded == c.Local {
			return netip.Addr{}, fmt.Errorf("invalid 6to4 destination %s", ip)
		}
		return embedded, nil
	}
	if !c.Relay.IsValid() {
		return netip.Addr{}, fmt.Errorf("native IPv6 destination %s requires a 6to4 relay", ip)
	}
	return c.Relay, nil
}

// PacketDestination returns the outer IPv4 destination for an outbound inner IPv6 packet.
func (c *SixToFourConfig) PacketDestination(payload []byte) (netip.Addr, error) {
	if len(payload) < 40 || payload[0]>>4 != 6 || netip.AddrFrom16([16]byte(payload[8:24])) != c.Inner {
		return netip.Addr{}, fmt.Errorf("invalid local 6to4 IPv6 source")
	}
	return c.Destination(netip.AddrFrom16([16]byte(payload[24:40])))
}

// Decapsulate validates and decapsulates an inbound Protocol 41 packet for this 6to4 endpoint.
func (c *SixToFourConfig) Decapsulate(packet []byte) []byte {
	if len(packet) < ipv4Header {
		return nil
	}
	source := netip.AddrFrom4([4]byte(packet[12:16]))
	if (!IsPublicIPv4(source) && source != c.Relay) || source == c.Local {
		return nil
	}
	payload := Decapsulate(packet, source, c.Local)
	if payload == nil {
		return nil
	}
	src6 := netip.AddrFrom16([16]byte(payload[8:24]))
	dst6 := netip.AddrFrom16([16]byte(payload[24:40]))
	if dst6 != c.Inner || !IsGlobalUnicastIPv6(src6) {
		return nil
	}
	if embedded, ok := SixToFourEmbeddedIPv4(src6); ok {
		if !IsPublicIPv4(embedded) || embedded != source {
			return nil
		}
	} else if !c.Relay.IsValid() || source != c.Relay {
		return nil
	}
	return payload
}

type sixToFourTemplate struct {
	relay  netip.Addr
	suffix [10]byte
}

func newSixToFourTemplate(relayText, innerText string) (*sixToFourTemplate, error) {
	relay, err := ParseSixToFourRelay(relayText)
	if err != nil {
		return nil, err
	}
	tmpl := &sixToFourTemplate{relay: relay}
	tmpl.suffix[9] = 1
	if innerText != "" {
		ip, err := ParseTunnelIPv6(innerText)
		if err != nil {
			return nil, err
		}
		if _, ok := SixToFourEmbeddedIPv4(ip); !ok {
			return nil, fmt.Errorf("6to4 ip6addr must be an unscoped 2002::/16 address")
		}
		raw := ip.As16()
		copy(tmpl.suffix[:], raw[6:])
	}
	return tmpl, nil
}

func (t *sixToFourTemplate) addressing(local netip.Addr) (*SixToFourConfig, error) {
	if !IsPublicIPv4(local) || local == t.relay {
		return nil, fmt.Errorf("6to4 requires a public IPv4 distinct from relay %s", t.relay)
	}
	raw := SixToFourAddress(local).As16()
	copy(raw[6:], t.suffix[:])
	return &SixToFourConfig{
		Local: local,
		Inner: netip.AddrFrom16(raw),
		Relay: t.relay,
	}, nil
}
