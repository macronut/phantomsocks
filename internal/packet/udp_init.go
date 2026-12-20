package packet

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"net"
	"net/netip"
	"strings"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/quic"
)

const (
	minJunkCount = 4
	maxJunkCount = 8
	minJunkSize  = 32
	maxJunkSize  = 256

	minPaddingSize = 16
	maxPaddingSize = 96
)

// UDPOptions configures protocol-agnostic pre-init decoy packets and optional low-TTL delivery.
type UDPOptions struct {
	Hints      uint32
	FakeTTL    int
	RestoreTTL int
	SNI        string
}

// Enabled reports whether any udp-init-* decoy hint is active.
// udp-ttl alone does not generate packets.
func (o UDPOptions) Enabled() bool {
	return o.Hints&UDPHintInit != 0
}

// BuildUDPInitPackets constructs decoy UDP datagrams according to opts.Hints.
// Order: zero datagram, QUIC Initial, DNS Query, STUN Binding Request, random junk packets.
func BuildUDPInitPackets(opts UDPOptions) [][]byte {
	if !opts.Enabled() {
		return nil
	}
	var pkts [][]byte
	if opts.Hints&UDPHintInitZero != 0 {
		pkts = append(pkts, make([]byte, randRange(8, 1031)))
	}
	if opts.Hints&UDPHintInitQUIC != 0 {
		if pkt, err := quic.BuildDecoyInitial(opts.SNI); err == nil {
			pkts = append(pkts, pkt)
		}
	}
	if opts.Hints&UDPHintInitDNS != 0 {
		if pkt := buildDNSQuery(opts.SNI); len(pkt) > 0 {
			pkts = append(pkts, pkt)
		}
	}
	if opts.Hints&UDPHintInitSTUN != 0 {
		pkts = append(pkts, buildSTUNRequest())
	}
	if opts.Hints&UDPHintInitJunk != 0 {
		pkts = append(pkts, buildJunkPackets()...)
	}
	return pkts
}

func encodeDNSName(domain string) []byte {
	if domain == "" || len(domain) > 253 {
		return nil
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return nil
	}
	labels := strings.Split(domain, ".")
	out := make([]byte, 0, len(domain)+2)
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

// buildDNSQuery builds a valid standard DNS A-record query with a random transaction ID.
// Returns nil when domain is empty, invalid, or an IP literal.
func buildDNSQuery(domain string) []byte {
	qname := encodeDNSName(domain)
	if len(qname) == 0 {
		return nil
	}
	pkt := make([]byte, 12+len(qname)+4)
	_, _ = rand.Read(pkt[:2])
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	off := copy(pkt[12:], qname) + 12
	binary.BigEndian.PutUint16(pkt[off:off+2], 1)   // QTYPE=A
	binary.BigEndian.PutUint16(pkt[off+2:off+4], 1) // QCLASS=IN
	return pkt
}

// buildSTUNRequest builds a valid 20-byte RFC 5389 STUN Binding Request.
func buildSTUNRequest() []byte {
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001)     // Binding Request
	binary.BigEndian.PutUint16(pkt[2:4], 0x0000)     // Length = 0
	binary.BigEndian.PutUint32(pkt[4:8], 0x2112A442) // Magic Cookie
	_, _ = rand.Read(pkt[8:20])                      // Transaction ID
	return pkt
}

// buildJunkPackets builds a random burst of random-length UDP junk datagrams.
func buildJunkPackets() [][]byte {
	count := randRange(minJunkCount, maxJunkCount)
	pkts := make([][]byte, 0, count)
	for range count {
		size := randRange(minJunkSize, maxJunkSize)
		buf := make([]byte, size)
		_, _ = rand.Read(buf)
		pkts = append(pkts, buf)
	}
	return pkts
}

// SendUDPInitPacketsTo sends decoy packets for opts to addr via pconn.
// When UDPHintTTL is set and FakeTTL > 0 and pconn supports TTL override,
// all decoy packets are sent with FakeTTL.
func SendUDPInitPacketsTo(pconn net.PacketConn, addr net.Addr, opts UDPOptions) error {
	pkts := BuildUDPInitPackets(opts)
	if len(pkts) == 0 {
		return nil
	}
	if opts.Hints&UDPHintTTL != 0 && opts.FakeTTL > 0 && netutil.CanWriteUDPToWithTTL(pconn) {
		return netutil.WriteUDPDatagramsToWithTTL(pconn, addr, pkts, opts.FakeTTL, opts.RestoreTTL)
	}
	for _, pkt := range pkts {
		if _, err := pconn.WriteTo(pkt, addr); err != nil {
			return err
		}
	}
	return nil
}

// SendUDPInitPackets sends decoy packets for opts using the provided writer function.
// Low-TTL override is not applicable to stream/chained outer connections.
func SendUDPInitPackets(send func([]byte) error, opts UDPOptions) error {
	pkts := BuildUDPInitPackets(opts)
	for _, pkt := range pkts {
		if err := send(pkt); err != nil {
			return err
		}
	}
	return nil
}

// RandomPaddingLen returns a random trailing zero-padding size clamped to maxRoom.
func RandomPaddingLen(maxRoom int) int {
	if maxRoom <= 0 {
		return 0
	}
	n := randRange(minPaddingSize, maxPaddingSize)
	if n > maxRoom {
		return maxRoom
	}
	return n
}

// JitteredKeepaliveSeconds returns a jittered keepalive interval around baseSec
// within [70%, 130%] (minimum 1 second). Returns 0 if baseSec <= 0.
func JitteredKeepaliveSeconds(baseSec int) int {
	if baseSec <= 0 {
		return 0
	}
	lo := max(1, (baseSec*7)/10)
	hi := max(lo, (baseSec*13+9)/10)
	return randRange(lo, hi)
}

func randRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	if err != nil {
		return lo
	}
	return lo + int(n.Int64())
}
