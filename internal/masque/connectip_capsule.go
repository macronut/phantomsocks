//go:build masque

package masque

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type capsuleType uint64

func appendCapsule(buf []byte, ct capsuleType, value []byte) []byte {
	buf = appendVarint(buf, uint64(ct))
	buf = appendVarint(buf, uint64(len(value)))
	return append(buf, value...)
}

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

	varintMax1 = (1 << 6) - 1
	varintMax2 = (1 << 14) - 1
	varintMax4 = (1 << 30) - 1
	varintMax8 = (1 << 62) - 1
)

func varintLen(v uint64) int {
	switch {
	case v <= varintMax1:
		return 1
	case v <= varintMax2:
		return 2
	case v <= varintMax4:
		return 4
	case v <= varintMax8:
		return 8
	default:
		panic(fmt.Sprintf("varint value %d exceeds RFC 9000 maximum", v))
	}
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v <= varintMax1:
		return append(b, byte(v))
	case v <= varintMax2:
		return append(b, 0x40|byte(v>>8), byte(v))
	case v <= varintMax4:
		return append(b, 0x80|byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	case v <= varintMax8:
		return append(b,
			0xc0|byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v),
		)
	default:
		panic(fmt.Sprintf("varint value %d exceeds RFC 9000 maximum", v))
	}
}

func parseVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	length := 1 << (b[0] >> 6)
	if len(b) < length {
		return 0, 0, io.ErrUnexpectedEOF
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, length, nil
}

type byteReader interface {
	io.Reader
	io.ByteReader
}

type simpleByteReader struct {
	io.Reader
	b [1]byte
}

func (r *simpleByteReader) ReadByte() (byte, error) {
	n, err := r.Reader.Read(r.b[:])
	if n == 1 {
		return r.b[0], nil
	}
	if err == nil {
		return 0, io.ErrNoProgress
	}
	return 0, err
}

func toByteReader(r io.Reader) byteReader {
	if br, ok := r.(byteReader); ok {
		return br
	}
	return &simpleByteReader{Reader: r}
}

func readVarint(r io.ByteReader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	length := 1 << (first >> 6)
	v := uint64(first & 0x3f)
	for i := 1; i < length; i++ {
		b, err := r.ReadByte()
		if err != nil {
			if err == io.EOF {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		v = (v << 8) | uint64(b)
	}
	return v, nil
}

type capsuleParser struct {
	br  *bufio.Reader
	cur io.LimitedReader
}

func newCapsuleParser(r io.Reader) *capsuleParser {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 32*1024)
	}
	return &capsuleParser{br: br}
}

func (p *capsuleParser) Next() (capsuleType, *io.LimitedReader, error) {
	if p.cur.N > 0 {
		if _, err := io.Copy(io.Discard, &p.cur); err != nil {
			return 0, nil, err
		}
	}
	ct, err := readVarint(p.br)
	if err != nil {
		return 0, nil, err
	}
	length, err := readVarint(p.br)
	if err != nil {
		if err == io.EOF {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	if length > math.MaxInt64 {
		return 0, nil, fmt.Errorf("capsule length %d overflows int64", length)
	}
	p.cur = io.LimitedReader{R: p.br, N: int64(length)}
	return capsuleType(ct), &p.cur, nil
}

type assignedAddress struct {
	RequestID uint64
	Prefix    netip.Prefix
}

type requestedAddress struct {
	RequestID uint64
	Prefix    netip.Prefix
}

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

// parseConnectIPURI parses and expands an RFC 9484 Section 3 URI Template for full IP proxying.
// Shorthand "host" or "host:port" inputs default to https://<host>/.well-known/masque/ip/*/*/.
func parseConnectIPURI(raw string) (*url.URL, string, int, error) {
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
		u.Path = connectIPDefaultPath
		u.RawPath = connectIPDefaultPath
	}
	if u.Port() == "" && net.ParseIP(host) != nil && strings.Contains(host, ":") && !strings.HasPrefix(u.Host, "[") {
		u.Host = "[" + host + "]"
	}

	return u, host, port, nil
}

// parseConnectIPRequestURI parses an explicit CONNECT-IP request URI override (tunnel.uri).
// Unlike parseConnectIPURI, an explicit origin URI without a path defaults to "/".
func parseConnectIPRequestURI(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty connect-ip request URI")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}

	s = strings.ReplaceAll(s, "{target}", "*")
	s = strings.ReplaceAll(s, "{ipproto}", "*")
	if strings.ContainsAny(s, "{}") {
		return nil, fmt.Errorf("unsupported URI template variables in %q", raw)
	}

	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("invalid connect-ip URI %q: %w", raw, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("connect-ip URI %q must use https scheme", raw)
	}
	u.Scheme = "https"

	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("connect-ip URI %q missing host", raw)
	}
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid connect-ip port %q in %q", portStr, raw)
		}
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if u.Port() == "" && net.ParseIP(host) != nil && strings.Contains(host, ":") && !strings.HasPrefix(u.Host, "[") {
		u.Host = "[" + host + "]"
	}
	return u, nil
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

func encodeAddressAssign(entries []assignedAddress) ([]byte, error) {
	var buf []byte
	for _, entry := range entries {
		addr := entry.Prefix.Addr().Unmap()
		if !addr.IsValid() {
			return nil, errors.New("invalid assigned address")
		}
		p, err := validateIPPrefixBits(addr, entry.Prefix.Bits())
		if err != nil {
			return nil, err
		}
		buf = appendVarint(buf, entry.RequestID)
		if addr.Is4() {
			buf = append(buf, 4)
			buf = append(buf, addr.AsSlice()...)
		} else {
			buf = append(buf, 6)
			buf = append(buf, addr.AsSlice()...)
		}
		buf = append(buf, byte(p.Bits()))
	}
	return buf, nil
}

func decodeAddressAssign(r io.Reader) ([]assignedAddress, error) {
	vr := toByteReader(r)
	var out []assignedAddress
	for {
		reqID, err := readVarint(vr)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode ADDRESS_ASSIGN request id: %w", err)
		}
		ver, err := vr.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("decode ADDRESS_ASSIGN version: %w", err)
		}
		addr, err := readIPAddress(vr, ver)
		if err != nil {
			return nil, fmt.Errorf("decode ADDRESS_ASSIGN ip: %w", err)
		}
		plen, err := vr.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("decode ADDRESS_ASSIGN prefix len: %w", err)
		}
		prefix, err := validateIPPrefixBits(addr, int(plen))
		if err != nil {
			return nil, fmt.Errorf("decode ADDRESS_ASSIGN: %w", err)
		}
		out = append(out, assignedAddress{RequestID: reqID, Prefix: prefix})
	}
}

func encodeAddressRequest(entries []requestedAddress) ([]byte, error) {
	var buf []byte
	for _, entry := range entries {
		if entry.RequestID == 0 {
			return nil, errors.New("ADDRESS_REQUEST request id must be non-zero")
		}
		addr := entry.Prefix.Addr().Unmap()
		if !addr.IsValid() {
			return nil, errors.New("invalid requested address")
		}
		p, err := validateIPPrefixBits(addr, entry.Prefix.Bits())
		if err != nil {
			return nil, err
		}
		buf = appendVarint(buf, entry.RequestID)
		if addr.Is4() {
			buf = append(buf, 4)
			buf = append(buf, addr.AsSlice()...)
		} else {
			buf = append(buf, 6)
			buf = append(buf, addr.AsSlice()...)
		}
		buf = append(buf, byte(p.Bits()))
	}
	return buf, nil
}

func decodeAddressRequest(r io.Reader) ([]requestedAddress, error) {
	vr := toByteReader(r)
	var out []requestedAddress
	for {
		reqID, err := readVarint(vr)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode ADDRESS_REQUEST request id: %w", err)
		}
		if reqID == 0 {
			return nil, errors.New("decode ADDRESS_REQUEST: request id must be non-zero")
		}
		ver, err := vr.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("decode ADDRESS_REQUEST version: %w", err)
		}
		addr, err := readIPAddress(vr, ver)
		if err != nil {
			return nil, fmt.Errorf("decode ADDRESS_REQUEST ip: %w", err)
		}
		plen, err := vr.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("decode ADDRESS_REQUEST prefix len: %w", err)
		}
		prefix, err := validateIPPrefixBits(addr, int(plen))
		if err != nil {
			return nil, fmt.Errorf("decode ADDRESS_REQUEST: %w", err)
		}
		out = append(out, requestedAddress{RequestID: reqID, Prefix: prefix})
	}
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
	vr := toByteReader(r)
	var out []ipAddressRange
	for {
		ver, err := vr.ReadByte()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT version: %w", err)
		}
		start, err := readIPAddress(vr, ver)
		if err != nil {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT start ip: %w", err)
		}
		end, err := readIPAddress(vr, ver)
		if err != nil {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT end ip: %w", err)
		}
		if start.Compare(end) > 0 {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT: start %s > end %s", start, end)
		}
		proto, err := vr.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("decode ROUTE_ADVERTISEMENT ip protocol: %w", err)
		}
		out = append(out, ipAddressRange{
			Start:      start,
			End:        end,
			IPProtocol: proto,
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

func parseOptionalTunnelIPv4(text string) (netip.Prefix, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return netip.Prefix{}, nil
	}
	if p, err := netip.ParsePrefix(text); err == nil {
		addr := p.Addr().Unmap()
		if !addr.Is4() {
			return netip.Prefix{}, fmt.Errorf("invalid ip4addr %q: require an IPv4 address or CIDR", text)
		}
		return netip.PrefixFrom(addr, p.Bits()).Masked(), nil
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid ip4addr %q: require an IPv4 address or CIDR", text)
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return netip.Prefix{}, fmt.Errorf("invalid ip4addr %q: require an IPv4 address or CIDR", text)
	}
	return netip.PrefixFrom(addr, 32), nil
}

func parseOptionalTunnelIPv6(text string) (netip.Prefix, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return netip.Prefix{}, nil
	}
	if p, err := netip.ParsePrefix(text); err == nil {
		addr := p.Addr().Unmap()
		if !addr.Is6() || addr.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid ip6addr %q: require an unscoped IPv6 address or CIDR", text)
		}
		return netip.PrefixFrom(addr, p.Bits()).Masked(), nil
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid ip6addr %q: require an unscoped IPv6 address or CIDR", text)
	}
	addr = addr.Unmap()
	if !addr.Is6() || addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid ip6addr %q: require an unscoped IPv6 address or CIDR", text)
	}
	return netip.PrefixFrom(addr, 128), nil
}
