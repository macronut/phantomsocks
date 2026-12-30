package packet

import (
	"encoding/binary"
	mathrand "math/rand/v2"

	"github.com/macronut/phantomsocks/internal/dns"
)

// IP layer and address-family hint bitmasks.
const (
	IPHintNone   uint32 = 0
	IPHintIPv4   uint32 = 1 << 0
	IPHintIPv6   uint32 = 1 << 1
	IPHintFakeIP uint32 = 1 << 2
)

// TCP transport, fragmentation, OOB, TFO, and fake-packet injection hint bitmasks.
const (
	TCPHintNone        uint32 = 0
	TCPHintTTL         uint32 = 1 << 0
	TCPHintWMD5        uint32 = 1 << 1
	TCPHintNACK        uint32 = 1 << 2
	TCPHintWACK        uint32 = 1 << 3
	TCPHintWCSUM       uint32 = 1 << 4
	TCPHintWSEQ        uint32 = 1 << 5
	TCPHintWTIME       uint32 = 1 << 6
	TCPHintOOB         uint32 = 1 << 7
	TCPHintTFO         uint32 = 1 << 8
	TCPHintNoTCP       uint32 = 1 << 9
	TCPHintDelay       uint32 = 1 << 10
	TCPHintReverse     uint32 = 1 << 11
	TCPHintSAT         uint32 = 1 << 12
	TCPHintRand        uint32 = 1 << 13
	TCPHintFrag        uint32 = 1 << 14
	TCPHintKeepAlive   uint32 = 1 << 15
	TCPHintSYNX2       uint32 = 1 << 16
	TCPHintDF          uint32 = 1 << 17
	TCPHintOFO         uint32 = 1 << 18
	TCPHintRandFlow    uint32 = 1 << 19
	TCPHintBadOpt      uint32 = 1 << 20
	TCPHintRace        uint32 = 1 << 21
	TCPHintIPv6AH      uint32 = 1 << 22
	TCPHintIPv6DestOpt uint32 = 1 << 23
	TCPHintIPv6PadN    uint32 = 1 << 24

	TCPHintIPv6Fake = TCPHintIPv6AH | TCPHintIPv6DestOpt | TCPHintIPv6PadN
	TCPHintFake     = TCPHintTTL | TCPHintWMD5 | TCPHintBadOpt | TCPHintNACK | TCPHintWACK | TCPHintWCSUM | TCPHintWSEQ | TCPHintWTIME | TCPHintIPv6Fake
	TCPHintInject   = TCPHintFake | TCPHintOFO | TCPHintRandFlow
	TCPHintModify   = TCPHintInject | TCPHintTFO | TCPHintOOB | TCPHintFrag | TCPHintReverse
)

// UDP transport hint bitmasks.
const (
	UDPHintNone          uint32 = 0
	UDPHintUDP           uint32 = 1 << 0
	UDPHintQUIC          uint32 = 1 << 1
	UDPHintInitZero      uint32 = 1 << 2
	UDPHintInitQUIC      uint32 = 1 << 3
	UDPHintInitDNS       uint32 = 1 << 4
	UDPHintInitSTUN      uint32 = 1 << 5
	UDPHintInitJunk      uint32 = 1 << 6
	UDPHintTTL           uint32 = 1 << 7
	UDPHintPadding       uint32 = 1 << 8
	UDPHintRandKeepalive uint32 = 1 << 9

	UDPHintAllow = UDPHintUDP | UDPHintQUIC
	UDPHintInit  = UDPHintInitZero | UDPHintInitQUIC | UDPHintInitDNS | UDPHintInitSTUN | UDPHintInitJunk
)

// QUIC transport and Initial-packet rewriting hint bitmasks.
const (
	QUICHintNone    uint32 = 0
	QUICHintFrag    uint32 = 1 << 0
	QUICHintTTL     uint32 = 1 << 1
	QUICHintRand    uint32 = 1 << 2
	QUICHintReverse uint32 = 1 << 3
	QUICHintBogus   uint32 = 1 << 4
	QUICHintACK     uint32 = 1 << 5

	QUICHintRewrite = QUICHintFrag | QUICHintBogus | QUICHintACK
	QUICHintModify  = QUICHintRewrite | QUICHintTTL
)

// TLS handshake and record-layer hint bitmasks.
const (
	TLSHintNone     uint32 = 0
	TLSHintTLS13    uint32 = 1 << 0
	TLSHintFrag     uint32 = 1 << 1
	TLSHintSubFrag  uint32 = 1 << 2
	TLSHintDiffVer  uint32 = 1 << 3
	TLSHintInsecure uint32 = 1 << 4
	TLSHintBadFake  uint32 = 1 << 5

	TLSHintRecordFrag = TLSHintFrag | TLSHintSubFrag | TLSHintDiffVer
)

// HTTP, ALPN, redirect, strip, and fronting hint bitmasks.
const (
	HTTPHintNone     uint32 = 0
	HTTPHintHTTPS    uint32 = dns.ALPNHTTPS
	HTTPHintHTTP2    uint32 = dns.ALPNHTTP2
	HTTPHintHTTP3    uint32 = dns.ALPNHTTP3
	HTTPHintMove     uint32 = 1 << 3
	HTTPHintStrip    uint32 = 1 << 4
	HTTPHintFronting uint32 = 1 << 5

	HTTPHintALPN = HTTPHintHTTPS | HTTPHintHTTP2 | HTTPHintHTTP3
)

// Hints groups outbound behavior bitmasks by protocol layer so each layer
// retains single-mask checks with room for future flags.
type Hints struct {
	IP   uint32
	TCP  uint32
	UDP  uint32
	QUIC uint32
	TLS  uint32
	HTTP uint32
}

// Merge combines all layer flags from other into h.
func (h *Hints) Merge(other Hints) {
	h.IP |= other.IP
	h.TCP |= other.TCP
	h.UDP |= other.UDP
	h.QUIC |= other.QUIC
	h.TLS |= other.TLS
	h.HTTP |= other.HTTP
}

// IsZero reports whether no hint bits are set in any layer.
func (h Hints) IsZero() bool {
	return h == (Hints{})
}

var allHints = map[string]Hints{
	"none": {},

	"https": {HTTP: HTTPHintHTTPS},
	"h2":    {HTTP: HTTPHintHTTP2},
	"h3":    {HTTP: HTTPHintHTTP3, UDP: UDPHintQUIC},

	"ipv4":   {IP: IPHintIPv4},
	"ipv6":   {IP: IPHintIPv6},
	"fakeip": {IP: IPHintFakeIP},

	"move":     {HTTP: HTTPHintMove},
	"strip":    {HTTP: HTTPHintStrip},
	"fronting": {HTTP: HTTPHintStrip | HTTPHintFronting},

	"tls1.3":       {TLS: TLSHintTLS13},
	"tls-frag":     {TLS: TLSHintFrag},
	"tls-subfrag":  {TLS: TLSHintSubFrag},
	"tls-diffver":  {TLS: TLSHintFrag | TLSHintDiffVer},
	"insecure":     {TLS: TLSHintInsecure},
	"tls-bad-fake": {TLS: TLSHintBadFake},

	"ttl":     {TCP: TCPHintTTL, UDP: UDPHintTTL},
	"tcp-ttl": {TCP: TCPHintTTL},
	"df":      {TCP: TCPHintDF},

	"w-md5":        {TCP: TCPHintWMD5},
	"n-ack":        {TCP: TCPHintNACK},
	"w-ack":        {TCP: TCPHintWACK},
	"w-csum":       {TCP: TCPHintWCSUM},
	"w-seq":        {TCP: TCPHintWSEQ},
	"w-time":       {TCP: TCPHintWTIME},
	"oob":          {TCP: TCPHintOOB},
	"tfo":          {TCP: TCPHintTFO},
	"no-tcp":       {TCP: TCPHintNoTCP},
	"delay":        {TCP: TCPHintDelay},
	"race":         {TCP: TCPHintRace},
	"reverse":      {TCP: TCPHintReverse},
	"ofo":          {TCP: TCPHintOFO},
	"sat":          {TCP: TCPHintSAT},
	"rand":         {TCP: TCPHintRand},
	"tcp-frag":     {TCP: TCPHintFrag},
	"keep-alive":   {TCP: TCPHintKeepAlive},
	"synx2":        {TCP: TCPHintSYNX2},
	"rand-flow":    {TCP: TCPHintRandFlow},
	"tcp-badopt":   {TCP: TCPHintBadOpt},
	"ipv6-ah":      {TCP: TCPHintIPv6AH},
	"ipv6-destopt": {TCP: TCPHintIPv6DestOpt},
	"ipv6-padn":    {TCP: TCPHintIPv6PadN},

	"udp":  {UDP: UDPHintUDP},
	"quic": {UDP: UDPHintQUIC},

	"udp-init-zero":      {UDP: UDPHintInitZero},
	"udp-init-quic":      {UDP: UDPHintInitQUIC},
	"udp-init-dns":       {UDP: UDPHintInitDNS},
	"udp-init-stun":      {UDP: UDPHintInitSTUN},
	"udp-init-junk":      {UDP: UDPHintInitJunk},
	"udp-ttl":            {UDP: UDPHintTTL},
	"udp-padding":        {UDP: UDPHintPadding},
	"udp-rand-keepalive": {UDP: UDPHintRandKeepalive},

	"quic-frag":    {UDP: UDPHintQUIC, QUIC: QUICHintFrag},
	"quic-ttl":     {UDP: UDPHintQUIC, QUIC: QUICHintFrag | QUICHintTTL},
	"quic-rand":    {UDP: UDPHintQUIC, QUIC: QUICHintFrag | QUICHintRand},
	"quic-reverse": {UDP: UDPHintQUIC, QUIC: QUICHintFrag | QUICHintReverse},
	"quic-bogus":   {UDP: UDPHintQUIC, QUIC: QUICHintBogus},
	"quic-ack":     {UDP: UDPHintQUIC, QUIC: QUICHintACK},
}

func selectHints(names ...string) map[string]Hints {
	m := make(map[string]Hints, len(names))
	for _, name := range names {
		if h, ok := allHints[name]; ok {
			m[name] = h
		}
	}
	return m
}

var udpHintMap = selectHints(
	"udp-init-zero", "udp-init-quic", "udp-init-dns", "udp-init-stun", "udp-init-junk",
	"udp-ttl", "udp-padding", "udp-rand-keepalive",
)

// UDPHints returns the protocol-agnostic UDP init, TTL, padding, and
// keepalive-jitter hint map reusable by over-UDP protocols.
func UDPHints() map[string]Hints {
	return udpHintMap
}

var tunnelHintMap = selectHints(
	"none",
	"https", "h2", "h3",
	"ipv4", "ipv6", "fakeip",
	"move", "strip", "fronting", "tls1.3",
	"ttl", "tcp-ttl", "w-md5", "tcp-badopt", "ipv6-ah", "ipv6-destopt", "ipv6-padn", "n-ack", "w-ack", "w-csum", "w-seq", "w-time",
	"tfo", "udp", "quic", "no-tcp", "delay", "race",
	"reverse", "ofo", "df", "sat", "rand", "rand-flow", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "insecure", "tls-bad-fake", "keep-alive", "synx2", "udp-init-zero",
	"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
)

// TunnelHints returns the hint map supported by userspace 6in4/6to4 tunnel outbounds.
func TunnelHints() map[string]Hints {
	return tunnelHintMap
}

var connectIPHintMap = selectHints(
	"none",
	"https", "h2", "h3",
	"ipv4", "ipv6", "fakeip",
	"move", "strip", "fronting", "tls1.3",
	"ttl", "tcp-ttl", "w-md5", "tcp-badopt", "ipv6-ah", "ipv6-destopt", "ipv6-padn", "n-ack", "w-ack", "w-csum", "w-seq", "w-time", "oob",
	"tfo", "udp", "quic", "no-tcp", "delay", "race",
	"reverse", "ofo", "df", "sat", "rand", "rand-flow", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "insecure", "tls-bad-fake", "keep-alive", "synx2", "udp-init-zero",
	"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
)

// ConnectIPHints returns the hint map supported by RFC 9484 CONNECT-IP outbounds.
func ConnectIPHints() map[string]Hints {
	return connectIPHintMap
}

var proxyDeviceHintMap = selectHints(
	"none",
	"https", "h2", "h3",
	"ipv4", "ipv6", "fakeip",
	"tls1.3", "insecure",
	"no-tcp", "keep-alive",
	"udp", "quic", "udp-init-zero",
)

// ProxyDeviceHints returns the hint map allowed for outbounds layered on top of
// an application-layer proxy via "@<outbound>", excluding packet modification hints.
func ProxyDeviceHints() map[string]Hints {
	return proxyDeviceHintMap
}

// DialConfig carries the per-outbound TCP parameters needed when dialing with connection tracking.
type DialConfig struct {
	Timeout uint16
	MaxTTL  byte
	MTU     uint16
	TCPHint uint32
}

const (
	ipProtoTCP     uint8 = 6
	ipProtoAH      uint8 = 51
	ipProtoDestOpt uint8 = 60
	ipv6DestOptLen       = 8
	ipv6AHLen            = 24
)

// IPv6FakeExtHeaderLen returns the byte length of the IPv6 extension headers
// generated by BuildIPv6FakeExtHeader for tcpHint.
func IPv6FakeExtHeaderLen(tcpHint uint32) int {
	n := 0
	if tcpHint&(TCPHintIPv6DestOpt|TCPHintIPv6PadN) != 0 {
		n += ipv6DestOptLen
	}
	if tcpHint&TCPHintIPv6AH != 0 {
		n += ipv6AHLen
	}
	return n
}

// AppendIPv6FakeExtHeader appends RFC 8200 §4.1-ordered IPv6 extension headers
// (Destination Options -> AH -> TCP) to dst. The appended length is at most
// ipv6DestOptLen+ipv6AHLen (32 bytes).
func AppendIPv6FakeExtHeader(dst []byte, tcpHint uint32) (firstNextHeader uint8, ext []byte) {
	if tcpHint&TCPHintIPv6Fake == 0 {
		return ipProtoTCP, nil
	}

	start := len(dst)
	hasDestOpt := tcpHint&(TCPHintIPv6DestOpt|TCPHintIPv6PadN) != 0
	hasAH := tcpHint&TCPHintIPv6AH != 0

	if hasDestOpt {
		destNext := ipProtoTCP
		if hasAH {
			destNext = ipProtoAH
		}
		switch {
		case tcpHint&TCPHintIPv6DestOpt != 0 && tcpHint&TCPHintIPv6PadN != 0:
			// Unknown 01 TLV (0x41, len=0) + non-zero PadN (0x01, len=2, data=[0x01, 0x00]).
			dst = append(dst, destNext, 0x00, 0x41, 0x00, 0x01, 0x02, 0x01, 0x00)
		case tcpHint&TCPHintIPv6DestOpt != 0:
			// Unknown 01 TLV (0x41, len=4): silently discarded per RFC 8200 §4.2.
			dst = append(dst, destNext, 0x00, 0x41, 0x04, 0x00, 0x00, 0x00, 0x00)
		default:
			// Non-zero PadN (0x01, len=4): silently discarded by Linux ip6_parse_tlv().
			dst = append(dst, destNext, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x00)
		}
	}

	if hasAH {
		var ah [ipv6AHLen]byte
		ah[0] = ipProtoTCP
		ah[1] = 4 // (4 + 2) * 4 = 24 bytes
		// Avoid IANA-reserved SPIs 0..255.
		spi := uint32(256) + mathrand.Uint32N(0xFFFFFF00)
		binary.BigEndian.PutUint32(ah[4:8], spi)
		binary.BigEndian.PutUint32(ah[8:12], 1)
		binary.BigEndian.PutUint64(ah[12:20], mathrand.Uint64())
		binary.BigEndian.PutUint32(ah[20:24], mathrand.Uint32())
		dst = append(dst, ah[:]...)
	}

	if hasDestOpt {
		return ipProtoDestOpt, dst[start:]
	}
	return ipProtoAH, dst[start:]
}

// BuildIPv6FakeExtHeader constructs RFC 8200 §4.1-ordered IPv6 extension headers
// (Destination Options -> AH -> TCP) that are silently dropped by default Linux
// hosts while remaining cleartext TCP chains for middleboxes.
func BuildIPv6FakeExtHeader(tcpHint uint32) (firstNextHeader uint8, ext []byte) {
	if tcpHint&TCPHintIPv6Fake == 0 {
		return ipProtoTCP, nil
	}
	return AppendIPv6FakeExtHeader(make([]byte, 0, IPv6FakeExtHeaderLen(tcpHint)), tcpHint)
}
