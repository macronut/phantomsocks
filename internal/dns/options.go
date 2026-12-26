package dns

import (
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"
)

// DNS upstream behavior hint bitmasks.
const (
	HintNone       uint32 = 0
	HintIPv4       uint32 = 1 << 0 // restrict answers to IPv4 (suppress AAAA)
	HintIPv6       uint32 = 1 << 1 // restrict answers to IPv6 (suppress A)
	HintMultiQuery uint32 = 1 << 2 // send QDCOUNT=2 with forward compression pointer 0xC012
	HintECS        uint32 = 1 << 3 // append pre-encoded EDNS0 Client Subnet OPT RR
	HintBadSubnet  uint32 = 1 << 4 // drop answers falling within BadSubnet
	HintPD         uint32 = 1 << 5 // prepend pre-parsed 12-byte IPv6 prefix to IPv4 answers
	HintFallback4  uint32 = 1 << 6 // Fallback holds an IPv4 address
	HintFallback6  uint32 = 1 << 7 // Fallback holds an IPv6 address
	HintDelay      uint32 = 1 << 8  // ignore UDP replies arriving earlier than DelayDur
	HintKeepAlive  uint32 = 1 << 9  // reuse connections for DoH, DoT, and DoQ upstreams
	HintInsecure   uint32 = 1 << 10 // skip TLS certificate verification for DoH, DoT, and DoQ
	HintHTTP3      uint32 = 1 << 11 // prefer HTTP/3 for DoH upstreams when supported

	HintRepack = HintECS | HintMultiQuery
	HintFilter = HintBadSubnet | HintPD
)

var dnsHintMap = map[string]uint32{
	"none":        HintNone,
	"ipv4":        HintIPv4,
	"ipv6":        HintIPv6,
	"multi-query": HintMultiQuery,
	"keep-alive":  HintKeepAlive,
	"keepalive":   HintKeepAlive,
	"insecure":    HintInsecure,
	"h3":          HintHTTP3,
}

// ServerOptions holds per-upstream DNS query parameters and precompiled fast-path state.
type ServerOptions struct {
	Hints       uint32
	ECS         string
	ECSRecord   []byte
	Type        string
	PD          string
	PDPrefix    [12]byte
	HasPDPrefix bool
	Domain      string
	BadSubnet   *net.IPNet
	Fallback    net.IP
	QType2      uint16
	Delay       int
	DelayDur    time.Duration
}

// DedupKey returns a deterministic key distinguishing all ServerOptions fields
// that affect upstream DNS resolution or answer filtering.
func (opts ServerOptions) DedupKey() string {
	var b strings.Builder
	b.WriteString(strconv.FormatUint(uint64(opts.Hints), 16))
	b.WriteByte('|')
	b.WriteString(opts.ECS)
	b.WriteByte('|')
	b.WriteString(opts.Type)
	b.WriteByte('|')
	b.WriteString(opts.PD)
	b.WriteByte('|')
	b.WriteString(opts.Domain)
	b.WriteByte('|')
	if opts.BadSubnet != nil {
		b.WriteString(opts.BadSubnet.String())
	}
	b.WriteByte('|')
	b.WriteString(opts.Fallback.String())
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(uint64(opts.QType2), 10))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(opts.Delay))
	return b.String()
}

// ApplyHints merges comma-separated DNS hint names (e.g. "ipv4,multi-query") into opts.Hints.
func (opts *ServerOptions) ApplyHints(hints string) {
	for h := range strings.SplitSeq(hints, ",") {
		if h == "" {
			continue
		}
		if v, ok := dnsHintMap[h]; ok {
			opts.Hints |= v
		} else {
			slog.Warn("unsupported dns hint", "hint", h)
		}
	}
}

// Compile derives bitmask hints and pre-encoded wire/prefix data from the configured fields.
func (opts *ServerOptions) Compile() {
	switch opts.Type {
	case "A":
		opts.Hints |= HintIPv4
	case "AAAA":
		opts.Hints |= HintIPv6
	}

	if opts.ECS != "" {
		if rec := EncodeECSRecord(opts.ECS); rec != nil {
			opts.ECSRecord = rec
			opts.Hints |= HintECS
		}
	}

	if opts.QType2 != 0 {
		opts.Hints |= HintMultiQuery
	}

	if opts.BadSubnet != nil {
		opts.Hints |= HintBadSubnet
	}

	if opts.PD != "" {
		opts.Hints |= HintPD
		if ip := net.ParseIP(opts.PD + "0.0.0.0").To16(); ip != nil {
			copy(opts.PDPrefix[:], ip[:12])
			opts.HasPDPrefix = true
		}
	}

	if opts.Fallback != nil {
		if opts.Fallback.To4() != nil {
			opts.Hints |= HintFallback4
		} else {
			opts.Hints |= HintFallback6
		}
	}

	if opts.Delay > 0 {
		opts.DelayDur = time.Duration(opts.Delay) * time.Millisecond
		opts.Hints |= HintDelay
	}
}

// ParseOptions parses URL query parameters into compiled ServerOptions.
func ParseOptions(options string) ServerOptions {
	var serverOpts ServerOptions
	for opt := range strings.SplitSeq(options, "&") {
		k, v, ok := strings.Cut(opt, "=")
		if !ok {
			continue
		}
		switch k {
		case "hint":
			serverOpts.ApplyHints(v)
		case "ecs":
			serverOpts.ECS = v
		case "pd":
			serverOpts.PD = v
		case "type":
			serverOpts.Type = v
		case "domain":
			serverOpts.Domain = v
		case "badsubnet":
			_, serverOpts.BadSubnet, _ = net.ParseCIDR(v)
		case "fallback":
			serverOpts.Fallback = net.ParseIP(v)
		case "qtype2":
			if qtype2, err := strconv.ParseUint(v, 10, 16); err == nil {
				serverOpts.QType2 = uint16(qtype2)
			}
		case "delay":
			if delay, err := strconv.Atoi(v); err == nil {
				serverOpts.Delay = delay
			}
		}
	}

	serverOpts.Compile()
	return serverOpts
}
