//go:build masque

package masque

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/macronut/phantomsocks/internal/quic"
)

const (
	maxControlCapsuleSize = 64 << 10
	maxCapsuleEntries     = 256
	maxDiscardCapsuleSize = 1 << 20
)

type capsuleType = uint64

const (
	connectIPProtocol     = "connect-ip"
	connectIPDefaultPath  = "/.well-known/masque/ip/*/*/"
	capsuleProtocolHeader = "Capsule-Protocol"

	// RFC 9297 Section 3.5 Capsule Type for HTTP Datagrams carried on a stream.
	capsuleDatagram capsuleType = 0x00

	// RFC 9484 Section 12.4 Capsule Types.
	capsuleAddressAssign      capsuleType = 0x01
	capsuleAddressRequest     capsuleType = 0x02
	capsuleRouteAdvertisement capsuleType = 0x03

	// RFC 9484 Section 6 Context ID for raw IP packets.
	ipDatagramContextID uint64 = 0

	maxDatagramCapsuleSize = 65535 + 16
)

type assignedAddress struct {
	RequestID uint64
	Prefix    netip.Prefix
}

type requestedAddress = assignedAddress

type ipAddressRange struct {
	Start      netip.Addr
	End        netip.Addr
	IPProtocol uint8
}

func (r ipAddressRange) contains(addr netip.Addr, proto uint8) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Is4() != r.Start.Is4() {
		return false
	}
	if r.IPProtocol != 0 && r.IPProtocol != proto {
		return false
	}
	return addr.Compare(r.Start) >= 0 && addr.Compare(r.End) <= 0
}

func parseConnectIPBaseURI(raw, defaultPath string) (*url.URL, string, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, "", 0, errors.New("connect-ip requires a proxy URI or address")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}

	// RFC 9484 Section 3: expand {target} and {ipproto} to "*" for full-tunnel IP proxying.
	s = strings.ReplaceAll(s, "{target}", "*")
	s = strings.ReplaceAll(s, "{ipproto}", "*")
	if strings.ContainsAny(s, "{}") {
		return nil, "", 0, fmt.Errorf("unsupported URI template variables in %q", raw)
	}

	u, err := url.Parse(s)
	if err != nil {
		return nil, "", 0, fmt.Errorf("invalid connect-ip URI %q: %w", raw, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, "", 0, fmt.Errorf("connect-ip URI %q must use https scheme", raw)
	}
	u.Scheme = "https"

	host := u.Hostname()
	if host == "" {
		return nil, "", 0, fmt.Errorf("connect-ip URI %q missing host", raw)
	}

	port := 443
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return nil, "", 0, fmt.Errorf("invalid connect-ip port %q in %q", portStr, raw)
		}
		port = p
	}

	if u.Path == "" {
		u.Path = defaultPath
		if defaultPath == connectIPDefaultPath {
			u.RawPath = defaultPath
		}
	}
	if u.Port() == "" && net.ParseIP(host) != nil && strings.Contains(host, ":") && !strings.HasPrefix(u.Host, "[") {
		u.Host = "[" + host + "]"
	}
	return u, host, port, nil
}

// parseConnectIPURI parses and expands an RFC 9484 Section 3 URI Template for full IP proxying.
// Shorthand "host" or "host:port" inputs default to https://<host>/.well-known/masque/ip/*/*/.
func parseConnectIPURI(raw string) (*url.URL, string, int, error) {
	return parseConnectIPBaseURI(raw, connectIPDefaultPath)
}

// parseConnectIPRequestURI parses an explicit CONNECT-IP request URI override (tunnel.uri).
// Unlike parseConnectIPURI, an explicit origin URI without a path defaults to "/".
func parseConnectIPRequestURI(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("empty connect-ip request URI")
	}
	u, _, _, err := parseConnectIPBaseURI(raw, "/")
	return u, err
}

func validateIPPrefixBits(addr netip.Addr, prefixLen int) (netip.Prefix, error) {
	maxBits := 32
	if addr.Is6() {
		maxBits = 128
	}
	if prefixLen < 0 || prefixLen > maxBits {
		return netip.Prefix{}, fmt.Errorf("invalid IP prefix length %d", prefixLen)
	}
	p := netip.PrefixFrom(addr, prefixLen)
	if !addr.IsUnspecified() && p.Masked().Addr() != addr {
		return netip.Prefix{}, fmt.Errorf("non-zero host bits in prefix %s", p)
	}
	return p, nil
}

func readIPAddress(r io.Reader, version byte) (netip.Addr, error) {
	switch version {
	case 4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return netip.Addr{}, err
		}
		return netip.AddrFrom4(b), nil
	case 6:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return netip.Addr{}, err
		}
		return netip.AddrFrom16(b), nil
	default:
		return netip.Addr{}, fmt.Errorf("invalid IP version %d", version)
	}
}

func encodeAddressItems(entries []assignedAddress, label string, requireNonZeroID bool) ([]byte, error) {
	var buf []byte
	for _, entry := range entries {
		if requireNonZeroID && entry.RequestID == 0 {
			return nil, fmt.Errorf("%s request id must be non-zero", label)
		}
		addr := entry.Prefix.Addr().Unmap()
		if !addr.IsValid() {
			return nil, fmt.Errorf("invalid %s address", label)
		}
		p, err := validateIPPrefixBits(addr, entry.Prefix.Bits())
		if err != nil {
			return nil, err
		}
		buf = quic.AppendVarint(buf, entry.RequestID)
		if addr.Is4() {
			buf = append(buf, 4)
		} else {
			buf = append(buf, 6)
		}
		buf = append(buf, addr.AsSlice()...)
		buf = append(buf, byte(p.Bits()))
	}
	return buf, nil
}

func decodeAddressItems(r io.Reader, label string, requireNonZeroID bool) ([]assignedAddress, error) {
	var out []assignedAddress
	var b [1]byte
	for {
		reqID, err := quic.ReadVarintFromReader(r)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode %s request id: %w", label, err)
		}
		if len(out) >= maxCapsuleEntries {
			return nil, fmt.Errorf("decode %s: too many entries (>%d)", label, maxCapsuleEntries)
		}
		if requireNonZeroID && reqID == 0 {
			return nil, fmt.Errorf("decode %s: request id must be non-zero", label)
		}
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, fmt.Errorf("decode %s version: %w", label, err)
		}
		addr, err := readIPAddress(r, b[0])
		if err != nil {
			return nil, fmt.Errorf("decode %s ip: %w", label, err)
		}
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, fmt.Errorf("decode %s prefix len: %w", label, err)
		}
		prefix, err := validateIPPrefixBits(addr, int(b[0]))
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", label, err)
		}
		out = append(out, assignedAddress{RequestID: reqID, Prefix: prefix})
	}
}

func encodeAddressAssign(entries []assignedAddress) ([]byte, error) {
	return encodeAddressItems(entries, "assigned", false)
}

func decodeAddressAssign(r io.Reader) ([]assignedAddress, error) {
	return decodeAddressItems(r, "ADDRESS_ASSIGN", false)
}

func encodeAddressRequest(entries []requestedAddress) ([]byte, error) {
	return encodeAddressItems(entries, "requested", true)
}

func decodeAddressRequest(r io.Reader) ([]requestedAddress, error) {
	return decodeAddressItems(r, "ADDRESS_REQUEST", true)
}

func encodeRouteAdvertisement(ranges []ipAddressRange) ([]byte, error) {
	var buf bytes.Buffer
	for _, r := range ranges {
		start := r.Start.Unmap()
		end := r.End.Unmap()
		if !start.IsValid() || !end.IsValid() || start.Is4() != end.Is4() {
			return nil, errors.New("invalid route advertisement IP range")
		}
		if start.Compare(end) > 0 {
			return nil, fmt.Errorf("invalid route advertisement range: start %s > end %s", start, end)
		}
		if start.Is4() {
			buf.WriteByte(4)
		} else {
			buf.WriteByte(6)
		}
		buf.Write(start.AsSlice())
		buf.Write(end.AsSlice())
		buf.WriteByte(r.IPProtocol)
	}
	return buf.Bytes(), nil
}

func decodeRouteAdvertisement(r io.Reader) ([]ipAddressRange, error) {
	var out []ipAddressRange
	var b [1]byte
	for {
		_, err := io.ReadFull(r, b[:])
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT version: %w", err)
		}
		ver := b[0]
		if len(out) >= maxCapsuleEntries {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT: too many entries (>%d)", maxCapsuleEntries)
		}
		start, err := readIPAddress(r, ver)
		if err != nil {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT start ip: %w", err)
		}
		end, err := readIPAddress(r, ver)
		if err != nil {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT end ip: %w", err)
		}
		if start.Compare(end) > 0 {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT: start %s > end %s", start, end)
		}
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT ip protocol: %w", err)
		}
		out = append(out, ipAddressRange{
			Start:      start,
			End:        end,
			IPProtocol: b[0],
		})
	}
}

func prefixToRange(p netip.Prefix, proto uint8) ipAddressRange {
	masked := p.Masked()
	start := masked.Addr().Unmap()
	bits := masked.Bits()
	if start.Is4() {
		a := start.As4()
		for i := bits; i < 32; i++ {
			a[i/8] |= 1 << (7 - (i % 8))
		}
		return ipAddressRange{Start: start, End: netip.AddrFrom4(a), IPProtocol: proto}
	}
	a := start.As16()
	for i := bits; i < 128; i++ {
		a[i/8] |= 1 << (7 - (i % 8))
	}
	return ipAddressRange{Start: start, End: netip.AddrFrom16(a), IPProtocol: proto}
}

func parseOptionalTunnelIP(text string, wantV6 bool) (netip.Prefix, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return netip.Prefix{}, nil
	}
	field, desc, fullBits := "ip4addr", "an IPv4 address or CIDR", 32
	if wantV6 {
		field, desc, fullBits = "ip6addr", "an unscoped IPv6 address or CIDR", 128
	}
	valid := func(a netip.Addr) bool {
		if wantV6 {
			return a.Is6() && a.Zone() == ""
		}
		return a.Is4()
	}
	if p, err := netip.ParsePrefix(text); err == nil {
		addr := p.Addr().Unmap()
		if !valid(addr) {
			return netip.Prefix{}, fmt.Errorf("invalid %s %q: require %s", field, text, desc)
		}
		return netip.PrefixFrom(addr, p.Bits()).Masked(), nil
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid %s %q: require %s", field, text, desc)
	}
	addr = addr.Unmap()
	if !valid(addr) {
		return netip.Prefix{}, fmt.Errorf("invalid %s %q: require %s", field, text, desc)
	}
	return netip.PrefixFrom(addr, fullBits), nil
}

func parseOptionalTunnelIPv4(text string) (netip.Prefix, error) {
	return parseOptionalTunnelIP(text, false)
}

func parseOptionalTunnelIPv6(text string) (netip.Prefix, error) {
	return parseOptionalTunnelIP(text, true)
}
