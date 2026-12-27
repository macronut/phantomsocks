//go:build tunnel

package tunnel

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
)

const (
	tcpOptNOP           = 1
	tcpOptTimestamp     = 8
	tcpOptTimestampLen  = 10
	tcpOptMD5           = 19
	tcpOptMD5Len        = 18
	staleTimestampDelta = 3600000
)

func cloneIPv6TCPHeader(pkt *stack.PacketBuffer, tcpHdr header.TCP) ([]byte, int) {
	ip := pkt.NetworkHeader().Slice()
	if len(ip) < header.IPv6MinimumSize {
		return nil, 0
	}
	return slices.Concat([]byte(ip), []byte(tcpHdr)), len(ip)
}

func encodeTimestampOption(tsVal, tsEcr uint32) []byte {
	// 2 NOPs + TCP Timestamps Option (kind 8, length 10) = 12 bytes (4-byte aligned).
	opt := make([]byte, 12)
	opt[0], opt[1] = tcpOptNOP, tcpOptNOP
	opt[2], opt[3] = tcpOptTimestamp, tcpOptTimestampLen
	binary.BigEndian.PutUint32(opt[4:8], tsVal)
	binary.BigEndian.PutUint32(opt[8:12], tsEcr)
	return opt
}

type handshakeTemplate struct {
	packet    []byte
	tcpOffset int
}

type tcpHandshakeCapture struct {
	stack     *Stack
	endpoint  tcpip.Endpoint
	synx2     bool
	randFlow  bool
	randFlows packet.RandFlowTracker
	synSent   atomic.Bool
	result    atomic.Pointer[handshakeTemplate]
}

func (*tcpHandshakeCapture) KUID() uint32 { return 0 }
func (*tcpHandshakeCapture) KGID() uint32 { return 0 }

// tcpHandshakeObserver observes outbound packets without installing firewall rules.
// It captures the final ESTABLISHED handshake ACK header template for packet injection
// and optionally duplicates the initial SYN packet when TCPHintSYNX2 is set.
type tcpHandshakeObserver struct{}

func (tcpHandshakeObserver) CheckPrerouting(*stack.PacketBuffer, *stack.Route, stack.AddressFamily) bool {
	return true
}
func (tcpHandshakeObserver) CheckInput(*stack.PacketBuffer, *stack.Route, stack.AddressFamily) bool {
	return true
}
func (tcpHandshakeObserver) CheckForward(*stack.PacketBuffer, *stack.Route, tcpip.NICID, stack.AddressFamily) bool {
	return true
}
func (tcpHandshakeObserver) CheckPostrouting(*stack.PacketBuffer, *stack.Route, tcpip.NICID, stack.AddressFamily) bool {
	return true
}
func (tcpHandshakeObserver) CheckIngress(*stack.PacketBuffer, *stack.Route, stack.AddressFamily) bool {
	return true
}
func (tcpHandshakeObserver) CheckEgress(*stack.PacketBuffer, *stack.Route, tcpip.NICID, stack.AddressFamily) bool {
	return true
}

func (tcpHandshakeObserver) CheckOutput(pkt *stack.PacketBuffer, _ *stack.Route, _ tcpip.NICID, family stack.AddressFamily) bool {
	capture, ok := pkt.Owner.(*tcpHandshakeCapture)
	if family != stack.IP6 || !ok {
		return true
	}

	h := header.TCP(pkt.TransportHeader().Slice())
	if len(h) < header.TCPMinimumSize {
		return true
	}

	if capture.synx2 && h.Flags() == header.TCPFlagSyn && pkt.Data().Size() == 0 && capture.synSent.CompareAndSwap(false, true) {
		if dup, _ := cloneIPv6TCPHeader(pkt, h); dup != nil {
			go func() { _ = capture.stack.WriteIPv6Packets(dup) }()
		}
		return true
	}

	if capture.randFlow && pkt.Data().Size() > 0 && h.Flags()&header.TCPFlagSyn == 0 && capture.randFlows.Contains(h.SequenceNumber()) {
		if ip := pkt.NetworkHeader().Slice(); len(ip) >= header.IPv6MinimumSize {
			packet.SetIPv6FlowLabel(ip, capture.randFlows.NextFlowLabel())
		}
	}

	if capture.result.Load() != nil || capture.endpoint.State() != uint32(tcp.StateEstablished) {
		return true
	}
	if h.Flags() == header.TCPFlagAck && pkt.Data().Size() == 0 {
		if snap, tcpOff := cloneIPv6TCPHeader(pkt, h); snap != nil {
			capture.result.Store(&handshakeTemplate{packet: snap, tcpOffset: tcpOff})
		}
	}
	return true
}

// tunnelPacketSender implements packet.PacketSender by crafting inner IPv6+TCP packets
// directly from the captured handshake header and writing them through the tunnel link.
type tunnelPacketSender struct {
	stack           *Stack
	capture         *tcpHandshakeCapture
	ipHeader        [header.IPv6MinimumSize]byte
	srcPort         uint16
	dstPort         uint16
	seq             uint32
	ack             uint32
	window          uint16
	hasTS           bool
	tsVal           uint32
	tsEcr           uint32
	defaultHopLimit uint8
}

var _ packet.PacketSender = (*tunnelPacketSender)(nil)

func newTunnelPacketSender(st *Stack, capture *tcpHandshakeCapture, tmpl *handshakeTemplate, maxTTL uint8) *tunnelPacketSender {
	if st == nil || tmpl == nil || tmpl.tcpOffset != header.IPv6MinimumSize || len(tmpl.packet) < header.IPv6MinimumSize+header.TCPMinimumSize {
		return nil
	}
	if tmpl.packet[0]>>4 != 6 || tmpl.packet[6] != uint8(header.TCPProtocolNumber) {
		return nil
	}
	tcpHdr := header.TCP(tmpl.packet[tmpl.tcpOffset:])
	tcpLen := int(tcpHdr.DataOffset())
	if tcpLen < header.TCPMinimumSize || tcpLen > len(tcpHdr) {
		return nil
	}
	opts := tcpHdr.ParsedOptions()
	hopLimit := tmpl.packet[7]
	if hopLimit == 0 {
		hopLimit = 64
	}
	if maxTTL > 0 {
		hopLimit = maxTTL
	}
	s := &tunnelPacketSender{
		stack:           st,
		capture:         capture,
		srcPort:         tcpHdr.SourcePort(),
		dstPort:         tcpHdr.DestinationPort(),
		seq:             tcpHdr.SequenceNumber(),
		ack:             tcpHdr.AckNumber(),
		window:          tcpHdr.WindowSize(),
		hasTS:           opts.TS,
		tsVal:           opts.TSVal,
		tsEcr:           opts.TSEcr,
		defaultHopLimit: hopLimit,
	}
	copy(s.ipHeader[:], tmpl.packet[:header.IPv6MinimumSize])
	return s
}

func (s *tunnelPacketSender) Seq() uint32            { return s.seq }
func (s *tunnelPacketSender) SetSeq(seq uint32)      { s.seq = seq }
func (s *tunnelPacketSender) AddTCPSeq(delta uint32) { s.seq += delta }
func (s *tunnelPacketSender) AddRandFlowRange(startSeq, length uint32) {
	if s.capture != nil && s.capture.randFlow && length > 0 {
		s.capture.randFlows.Add(startSeq, length)
	}
}

func (s *tunnelPacketSender) buildTCPOptions(tcpHint uint32) []byte {
	switch {
	case tcpHint&packet.TCPHintWMD5 != 0:
		// 2 NOPs + TCP MD5 Signature Option (kind 19, length 18, 16 zero bytes) = 20 bytes (4-byte aligned).
		opt := make([]byte, 20)
		opt[0], opt[1] = tcpOptNOP, tcpOptNOP
		opt[2], opt[3] = tcpOptMD5, tcpOptMD5Len
		return opt
	case tcpHint&packet.TCPHintWTIME != 0:
		if s.hasTS {
			return encodeTimestampOption(s.tsVal-staleTimestampDelta, s.tsEcr)
		}
		return encodeTimestampOption(0, 0)
	case tcpHint&packet.TCPHintBadOpt != 0:
		// Pad TCP options to the 40-byte maximum (60-byte header, doff=15), keeping valid Timestamp first.
		opt := make([]byte, 40)
		off := 0
		if s.hasTS {
			copy(opt, encodeTimestampOption(s.tsVal, s.tsEcr))
			off = 12
		}
		for i := off; i < 36; i++ {
			opt[i] = tcpOptNOP
		}
		opt[36], opt[37] = 253, 255
		return opt
	case s.hasTS:
		// Preserve negotiated TCP timestamps so valid/reverse/TTL-limited segments pass PAWS.
		return encodeTimestampOption(s.tsVal, s.tsEcr)
	default:
		return nil
	}
}

func (s *tunnelPacketSender) buildModifiedTCPPackets(payload []byte, tcpHint uint32, ttl uint8) ([][]byte, error) {
	seq := s.seq
	ack := s.ack
	flags := uint8(header.TCPFlagAck | header.TCPFlagPsh)

	if tcpHint&packet.TCPHintNACK != 0 {
		flags &^= uint8(header.TCPFlagAck)
		ack = 0
	} else if tcpHint&packet.TCPHintWACK != 0 {
		ack += uint32(s.window)
	}

	if tcpHint&packet.TCPHintWSEQ != 0 {
		seq--
		shifted := make([]byte, len(payload)+1)
		shifted[0] = 0xFF
		copy(shifted[1:], payload)
		payload = shifted
	}

	extNextHdr, extHdr := packet.BuildIPv6FakeExtHeader(tcpHint)
	opts := s.buildTCPOptions(tcpHint)
	tcpHdrLen := header.TCPMinimumSize + len(opts)
	mtu := s.stack.mtu
	if mtu <= 0 {
		mtu = defaultMTU
	}
	maxPayload := mtu - header.IPv6MinimumSize - len(extHdr) - tcpHdrLen
	if maxPayload <= 0 {
		return nil, fmt.Errorf("tunnel MTU %d too small for TCP header (%d bytes)", mtu, len(extHdr)+tcpHdrLen)
	}

	hopLimit := s.defaultHopLimit
	if ttl > 0 && (tcpHint&packet.TCPHintTTL != 0 || tcpHint == packet.TCPHintNone) {
		hopLimit = ttl
	}

	buildOne := func(segSeq uint32, chunk []byte) []byte {
		totalLen := header.IPv6MinimumSize + len(extHdr) + tcpHdrLen + len(chunk)
		pkt := make([]byte, totalLen)
		copy(pkt[:header.IPv6MinimumSize], s.ipHeader[:])

		ip := header.IPv6(pkt)
		ip.SetPayloadLength(uint16(len(extHdr) + tcpHdrLen + len(chunk)))
		ip.SetNextHeader(extNextHdr)
		ip.SetHopLimit(hopLimit)

		if len(extHdr) > 0 {
			copy(pkt[header.IPv6MinimumSize:], extHdr)
		}
		seg := header.TCP(pkt[header.IPv6MinimumSize+len(extHdr):])
		seg.SetSourcePort(s.srcPort)
		seg.SetDestinationPort(s.dstPort)
		seg.SetSequenceNumber(segSeq)
		seg.SetAckNumber(ack)
		seg[header.TCPDataOffset] = byte(tcpHdrLen/4) << 4
		seg.SetFlags(flags)
		seg.SetWindowSize(s.window)
		seg.SetUrgentPointer(0)
		if len(opts) > 0 {
			copy(seg[header.TCPMinimumSize:tcpHdrLen], opts)
		}
		copy(seg[tcpHdrLen:], chunk)

		seg.SetChecksum(0)
		pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(seg)))
		csum := ^checksum.Checksum(seg, pseudo)
		if tcpHint&packet.TCPHintWCSUM != 0 {
			// Guarantee an invalid TCP checksum.
			csum ^= 0xFFFF
		}
		seg.SetChecksum(csum)
		return pkt
	}

	if len(payload) == 0 {
		return [][]byte{buildOne(seq, nil)}, nil
	}

	var packets [][]byte
	for off := 0; off < len(payload); off += maxPayload {
		end := min(off+maxPayload, len(payload))
		packets = append(packets, buildOne(seq+uint32(off), payload[off:end]))
	}
	return packets, nil
}

func (s *tunnelPacketSender) SendModifiedPacket(payload []byte, tcpHint uint32, ttl uint8, count int) error {
	if count <= 0 {
		return nil
	}
	packets, err := s.buildModifiedTCPPackets(payload, tcpHint, ttl)
	if err != nil {
		return err
	}
	for range count {
		if err := s.stack.WriteIPv6Packets(packets...); err != nil {
			return err
		}
	}
	return nil
}

// tunnelUDPConn wraps a userspace gonet.UDPConn and implements netutil.UDPTTLWriter
// so QUIC hints (e.g. quic-ttl) can send low-HopLimit IPv6 UDP packets directly.
type tunnelUDPConn struct {
	*gonet.UDPConn
	stack  *Stack
	local  netip.AddrPort
	remote netip.AddrPort
}

var _ netutil.UDPTTLWriter = (*tunnelUDPConn)(nil)

func (c *tunnelUDPConn) buildIPv6UDPPacket(payload []byte, hopLimit uint8) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	pkt := make([]byte, header.IPv6MinimumSize+udpLen)
	pkt[0] = 0x60

	ip := header.IPv6(pkt)
	ip.SetPayloadLength(uint16(udpLen))
	ip.SetNextHeader(uint8(header.UDPProtocolNumber))
	ip.SetHopLimit(hopLimit)
	ip.SetSourceAddress(tcpip.AddrFrom16(c.local.Addr().As16()))
	ip.SetDestinationAddress(tcpip.AddrFrom16(c.remote.Addr().As16()))

	u := header.UDP(pkt[header.IPv6MinimumSize:])
	u.SetSourcePort(c.local.Port())
	u.SetDestinationPort(c.remote.Port())
	u.SetLength(uint16(udpLen))
	copy(u[header.UDPMinimumSize:], payload)
	u.SetChecksum(0)
	pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(udpLen))
	csum := ^checksum.Checksum(u, pseudo)
	if csum == 0 {
		// RFC 2460 section 8.1: IPv6 UDP checksum 0x0000 is transmitted as 0xFFFF.
		csum = 0xFFFF
	}
	u.SetChecksum(csum)
	return pkt
}

// WriteWithTTL sends each datagram encapsulated as an IPv6 UDP packet with the specified Hop Limit.
func (c *tunnelUDPConn) WriteWithTTL(datagrams [][]byte, ttl int) error {
	if len(datagrams) == 0 || ttl <= 0 {
		return nil
	}
	hopLimit := uint8(min(ttl, 255))
	packets := make([][]byte, 0, len(datagrams))
	for _, d := range datagrams {
		packets = append(packets, c.buildIPv6UDPPacket(d, hopLimit))
	}
	return c.stack.WriteIPv6Packets(packets...)
}
