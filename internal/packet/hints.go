package packet

import "github.com/macronut/phantomsocks/internal/dns"

// IP layer and address-family hint bitmasks.
const (
	IPHintNone   uint32 = 0
	IPHintIPv4   uint32 = 1 << 0
	IPHintIPv6   uint32 = 1 << 1
	IPHintFakeIP uint32 = 1 << 2
	IPHintTTL    uint32 = 1 << 3
	IPHintDF     uint32 = 1 << 4
)

// TCP transport, fragmentation, OOB, TFO, and fake-packet injection hint bitmasks.
const (
	TCPHintNone      uint32 = 0
	TCPHintTTL       uint32 = 1 << 0
	TCPHintWMD5      uint32 = 1 << 1
	TCPHintNACK      uint32 = 1 << 2
	TCPHintWACK      uint32 = 1 << 3
	TCPHintWCSUM     uint32 = 1 << 4
	TCPHintWSEQ      uint32 = 1 << 5
	TCPHintWTIME     uint32 = 1 << 6
	TCPHintOOB       uint32 = 1 << 7
	TCPHintTFO       uint32 = 1 << 8
	TCPHintNoTCP     uint32 = 1 << 9
	TCPHintDelay     uint32 = 1 << 10
	TCPHintReverse   uint32 = 1 << 11
	TCPHintSAT       uint32 = 1 << 12
	TCPHintRand      uint32 = 1 << 13
	TCPHintFrag      uint32 = 1 << 14
	TCPHintKeepAlive uint32 = 1 << 15
	TCPHintSYNX2     uint32 = 1 << 16

	TCPHintFake   = TCPHintTTL | TCPHintWMD5 | TCPHintNACK | TCPHintWACK | TCPHintWCSUM | TCPHintWSEQ | TCPHintWTIME
	TCPHintModify = TCPHintFake | TCPHintTFO | TCPHintOOB | TCPHintFrag | TCPHintReverse
)

// UDP transport hint bitmasks.
const (
	UDPHintNone uint32 = 0
	UDPHintUDP  uint32 = 1 << 0
	UDPHintQUIC uint32 = 1 << 1
	UDPHintZero uint32 = 1 << 2

	UDPHintAllow = UDPHintUDP | UDPHintQUIC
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
	TLSHintNone    uint32 = 0
	TLSHintTLS13   uint32 = 1 << 0
	TLSHintFrag    uint32 = 1 << 1
	TLSHintSubFrag uint32 = 1 << 2
	TLSHintDiffVer uint32 = 1 << 3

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

	"tls1.3":      {TLS: TLSHintTLS13},
	"tls-frag":    {TLS: TLSHintFrag},
	"tls-subfrag": {TLS: TLSHintSubFrag},
	"tls-diffver": {TLS: TLSHintFrag | TLSHintDiffVer},

	"ttl": {IP: IPHintTTL, TCP: TCPHintTTL},
	"df":  {IP: IPHintDF},

	"w-md5":      {TCP: TCPHintWMD5},
	"n-ack":      {TCP: TCPHintNACK},
	"w-ack":      {TCP: TCPHintWACK},
	"w-csum":     {TCP: TCPHintWCSUM},
	"w-seq":      {TCP: TCPHintWSEQ},
	"w-time":     {TCP: TCPHintWTIME},
	"oob":        {TCP: TCPHintOOB},
	"tfo":        {TCP: TCPHintTFO},
	"no-tcp":     {TCP: TCPHintNoTCP},
	"delay":      {TCP: TCPHintDelay},
	"reverse":    {TCP: TCPHintReverse},
	"sat":        {TCP: TCPHintSAT},
	"rand":       {TCP: TCPHintRand},
	"tcp-frag":   {TCP: TCPHintFrag},
	"keep-alive": {TCP: TCPHintKeepAlive},
	"synx2":      {TCP: TCPHintSYNX2},

	"udp":  {UDP: UDPHintUDP},
	"quic": {UDP: UDPHintQUIC},
	"zero": {UDP: UDPHintZero},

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

// DialConfig carries the per-outbound TCP parameters needed when dialing with connection tracking.
type DialConfig struct {
	Timeout uint16
	MaxTTL  byte
	MTU     uint16
	TCPHint uint32
}
