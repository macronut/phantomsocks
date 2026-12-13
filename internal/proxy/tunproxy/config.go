package tunproxy

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	// DefaultDeviceName is the default Linux TUN interface name.
	DefaultDeviceName = "tun0"
	// DefaultMTU is the default MTU configured on the TUN interface and gVisor stack.
	DefaultMTU = 1500
	// MinMTU is the minimum accepted MTU (RFC 791 IPv4 minimum reassembly size).
	MinMTU = 576
	// MinIPv6MTU is the minimum MTU required when an IPv6 address is assigned (RFC 8200).
	MinIPv6MTU = 1280
	// MaxMTU is the maximum accepted MTU.
	MaxMTU = 65535

	// maxInterfaceNameLen matches Linux IFNAMSIZ - 1.
	maxInterfaceNameLen = 15
)

// Options holds parsed configuration for a Linux TUN inbound.
type Options struct {
	Name       string
	Addresses  []netip.Prefix
	MTU        int
	MultiQueue bool
	Script     string
}

// ParseOptions validates and normalizes TUN inbound configuration fields.
func ParseOptions(name, address string, mtu int, multiQueue bool, script string) (Options, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = DefaultDeviceName
	}
	if len(name) > maxInterfaceNameLen {
		return Options{}, fmt.Errorf("TUN interface name %q exceeds %d bytes", name, maxInterfaceNameLen)
	}
	if strings.ContainsAny(name, " \t\r\n/\x00") {
		return Options{}, fmt.Errorf("invalid TUN interface name %q", name)
	}

	var (
		addrs   []netip.Prefix
		hasIPv6 bool
	)
	for entry := range strings.SplitSeq(address, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		prefix, err := parseInterfacePrefix(entry)
		if err != nil {
			return Options{}, err
		}
		if prefix.Addr().Is6() {
			hasIPv6 = true
		}
		addrs = append(addrs, prefix)
	}

	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mtu < MinMTU || mtu > MaxMTU {
		return Options{}, fmt.Errorf("TUN MTU %d out of range [%d, %d]", mtu, MinMTU, MaxMTU)
	}
	if hasIPv6 && mtu < MinIPv6MTU {
		return Options{}, fmt.Errorf("TUN MTU %d must be at least %d when IPv6 address is configured", mtu, MinIPv6MTU)
	}

	return Options{
		Name:       name,
		Addresses:  addrs,
		MTU:        mtu,
		MultiQueue: multiQueue,
		Script:     strings.TrimSpace(script),
	}, nil
}

func parseInterfacePrefix(text string) (netip.Prefix, error) {
	if strings.Contains(text, "/") {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid TUN address %q: %w", text, err)
		}
		addr := prefix.Addr()
		if addr.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid TUN address %q: IPv6 zone is not allowed", text)
		}
		if addr.Is4In6() {
			addr = addr.Unmap()
			bits := prefix.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, fmt.Errorf("invalid TUN address %q: invalid IPv4-mapped prefix length", text)
			}
			prefix = netip.PrefixFrom(addr, bits)
		}
		if addr.IsUnspecified() {
			return netip.Prefix{}, fmt.Errorf("invalid TUN address %q: unspecified address", text)
		}
		return prefix, nil
	}

	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid TUN address %q: %w", text, err)
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid TUN address %q: IPv6 zone is not allowed", text)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return netip.Prefix{}, fmt.Errorf("invalid TUN address %q: unspecified address", text)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
