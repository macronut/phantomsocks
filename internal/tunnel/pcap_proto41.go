//go:build tunnel

package tunnel

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

const (
	ethHeaderLen   = 14
	ethMinFrameLen = 60
	ethARPLen      = ethHeaderLen + 28

	etherTypeIPv4 = 0x0800
	etherTypeARP  = 0x0806

	arpHTYPEEthernet = 1
	arpOpRequest     = 1
	arpOpReply       = 2

	ipv4FlagReserved   = 0x8000
	ipv4FlagDF         = 0x4000
	ipv4FlagMF         = 0x2000
	ipv4FragOffsetMask = 0x1fff
	ipv4FragMask       = ipv4FlagMF | ipv4FragOffsetMask
	ipv4MaxTotalLen    = 65535
	ipv4MaxPayloadLen  = ipv4MaxTotalLen - ipv4Header

	maxFragmentDatagrams = 128
	maxFragmentBytes     = 4 << 20
	fragmentTimeout      = 30 * time.Second
)

var zeroMAC [6]byte

func ipv4HeaderChecksum(p []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(p); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func parseProtocol41Header(p []byte) (int, bool) {
	if len(p) < ipv4Header || p[0]>>4 != 4 || p[9] != ipv4Protocol {
		return 0, false
	}
	hdrLen := int(p[0]&0x0f) * 4
	totalLen := int(binary.BigEndian.Uint16(p[2:4]))
	flags := binary.BigEndian.Uint16(p[6:8])
	if hdrLen < ipv4Header || hdrLen > len(p) || totalLen != len(p) || ipv4HeaderChecksum(p[:hdrLen]) != 0 || flags&ipv4FlagReserved != 0 {
		return 0, false
	}
	return hdrLen, true
}

func validEthernetMAC(mac []byte) bool {
	return len(mac) == 6 && mac[0]&1 == 0 && !bytes.Equal(mac, zeroMAC[:])
}

func buildEthernetIPv4Frame(packet []byte, srcMAC, dstMAC net.HardwareAddr) []byte {
	frame := make([]byte, max(ethMinFrameLen, ethHeaderLen+len(packet)))
	copy(frame[0:6], dstMAC)
	copy(frame[6:12], srcMAC)
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv4)
	copy(frame[ethHeaderLen:], packet)
	return frame
}

func buildARPRequestFrame(srcIP, targetIP netip.Addr, srcMAC net.HardwareAddr) []byte {
	frame := make([]byte, ethMinFrameLen)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], srcMAC)
	binary.BigEndian.PutUint16(frame[12:14], etherTypeARP)

	arp := frame[ethHeaderLen:]
	binary.BigEndian.PutUint16(arp[0:2], arpHTYPEEthernet)
	binary.BigEndian.PutUint16(arp[2:4], etherTypeIPv4)
	arp[4], arp[5] = 6, 4 // MAC len = 6, IPv4 len = 4
	binary.BigEndian.PutUint16(arp[6:8], arpOpRequest)
	copy(arp[8:14], srcMAC)
	copy(arp[14:18], srcIP.AsSlice())
	copy(arp[24:28], targetIP.AsSlice())
	return frame
}

func extractEthernetIPv4(frame []byte) []byte {
	if len(frame) < ethHeaderLen || binary.BigEndian.Uint16(frame[12:14]) != etherTypeIPv4 {
		return nil
	}
	p := frame[ethHeaderLen:]
	if len(p) < ipv4Header || p[0]>>4 != 4 {
		return nil
	}
	totalLen := int(binary.BigEndian.Uint16(p[2:4]))
	if totalLen < ipv4Header || totalLen > len(p) {
		return nil
	}
	return p[:totalLen]
}

// fragmentIPv4Packet splits an unfragmented IPv4 packet into MTU-sized fragments if needed.
func fragmentIPv4Packet(packet []byte, mtu int) ([][]byte, error) {
	headerLen, ok := parseProtocol41Header(packet)
	if !ok || headerLen != ipv4Header || binary.BigEndian.Uint16(packet[6:8])&ipv4FragMask != 0 {
		return nil, fmt.Errorf("invalid outbound Protocol 41 IPv4 datagram")
	}
	if len(packet) <= mtu {
		return [][]byte{packet}, nil
	}
	chunkSize := (mtu - headerLen) &^ 7
	if chunkSize < 8 {
		return nil, fmt.Errorf("interface MTU %d is too small for Protocol 41", mtu)
	}
	payloadLen := len(packet) - headerLen
	var out [][]byte
	for offset := 0; offset < payloadLen; offset += chunkSize {
		end := min(offset+chunkSize, payloadLen)
		frag := make([]byte, headerLen+end-offset)
		copy(frag[:headerLen], packet[:headerLen])
		copy(frag[headerLen:], packet[headerLen+offset:headerLen+end])
		fragFlags := uint16(offset / 8)
		if end < payloadLen {
			fragFlags |= ipv4FlagMF
		}
		binary.BigEndian.PutUint16(frag[2:4], uint16(len(frag)))
		binary.BigEndian.PutUint16(frag[6:8], fragFlags)
		frag[10], frag[11] = 0, 0
		binary.BigEndian.PutUint16(frag[10:12], ipv4HeaderChecksum(frag[:headerLen]))
		out = append(out, frag)
	}
	return out, nil
}

type ipv4FragmentKey struct {
	source, destination netip.Addr
	id                  uint16
}

type ipv4FragmentPiece struct {
	offset int
	data   []byte
}

type ipv4FragmentDatagram struct {
	header  []byte
	pieces  []ipv4FragmentPiece
	end     int
	ecnMask byte // bitmask of seen ECN codepoints (1<<0..1<<3)
	bytes   int
	invalid bool
	expires time.Time
}

// ipv4Reassembler performs bounded RFC-compliant IPv4 Protocol 41 fragment reassembly.
type ipv4Reassembler struct {
	local, peer   netip.Addr
	fragments     map[ipv4FragmentKey]*ipv4FragmentDatagram
	fragmentBytes int
}

func newIPv4Reassembler(local, peer netip.Addr) *ipv4Reassembler {
	return &ipv4Reassembler{
		local:     local,
		peer:      peer,
		fragments: make(map[ipv4FragmentKey]*ipv4FragmentDatagram),
	}
}

func (r *ipv4Reassembler) expire(now time.Time) {
	for key, d := range r.fragments {
		if !now.Before(d.expires) {
			r.fragmentBytes -= d.bytes
			delete(r.fragments, key)
		}
	}
}

func (r *ipv4Reassembler) invalidate(d *ipv4FragmentDatagram) {
	r.fragmentBytes -= d.bytes
	d.bytes = 0
	d.header = nil
	d.pieces = nil
	d.invalid = true
}

func (r *ipv4Reassembler) accept(p []byte, now time.Time) []byte {
	headerLen, ok := parseProtocol41Header(p)
	if !ok || netip.AddrFrom4([4]byte(p[16:20])) != r.local {
		return nil
	}
	source := netip.AddrFrom4([4]byte(p[12:16]))
	if r.peer.IsValid() && source != r.peer {
		return nil
	}

	fragField := binary.BigEndian.Uint16(p[6:8])
	if fragField&ipv4FragMask == 0 {
		return p // Complete unfragmented datagram.
	}
	if fragField&ipv4FlagDF != 0 {
		return nil // Reject fragmented packet with DF set.
	}

	r.expire(now)

	offset := int(fragField&ipv4FragOffsetMask) * 8
	payload := p[headerLen:]
	end := offset + len(payload)
	more := fragField&ipv4FlagMF != 0

	key := ipv4FragmentKey{source: source, destination: r.local, id: binary.BigEndian.Uint16(p[4:6])}
	d := r.fragments[key]
	if d == nil {
		if len(r.fragments) >= maxFragmentDatagrams {
			return nil
		}
		d = &ipv4FragmentDatagram{end: -1, expires: now.Add(fragmentTimeout)}
		r.fragments[key] = d
	}
	if d.invalid {
		return nil
	}

	if !validFragmentBounds(d, offset, end, more) {
		r.invalidate(d)
		return nil
	}
	if !more {
		d.end = end
	}

	// RFC 3168: mixing Not-ECT with ECT/CE across fragments is invalid.
	d.ecnMask |= 1 << (p[1] & 3)
	if d.ecnMask&1 != 0 && d.ecnMask&^byte(1) != 0 {
		r.invalidate(d)
		return nil
	}

	// Reject overlapping fragments; silently ignore exact duplicates.
	for _, piece := range d.pieces {
		pieceEnd := piece.offset + len(piece.data)
		if offset < pieceEnd && end > piece.offset {
			if offset == piece.offset && end == pieceEnd && bytes.Equal(piece.data, payload) {
				return nil
			}
			r.invalidate(d)
			return nil
		}
	}

	if offset == 0 {
		d.header = bytes.Clone(p[:headerLen])
	}
	if r.fragmentBytes+len(payload) > maxFragmentBytes {
		r.invalidate(d)
		return nil
	}
	d.pieces = append(d.pieces, ipv4FragmentPiece{offset: offset, data: bytes.Clone(payload)})
	d.bytes += len(payload)
	r.fragmentBytes += len(payload)

	if d.header == nil || d.end < 0 || d.bytes != d.end {
		return nil
	}
	result, ok := reassembleDatagram(d)
	if !ok {
		r.invalidate(d)
		return nil
	}
	r.fragmentBytes -= d.bytes
	delete(r.fragments, key)
	return result
}

func validFragmentBounds(d *ipv4FragmentDatagram, offset, end int, more bool) bool {
	if end > ipv4MaxPayloadLen || end <= offset || (more && (end-offset)%8 != 0) {
		return false
	}
	if d.end >= 0 && (end > d.end || (more && end >= d.end) || (!more && end != d.end)) {
		return false
	}
	if !more {
		for _, piece := range d.pieces {
			if piece.offset+len(piece.data) > end {
				return false
			}
		}
	}
	return true
}

func reassembleDatagram(d *ipv4FragmentDatagram) ([]byte, bool) {
	if len(d.header)+d.end > ipv4MaxTotalLen {
		return nil, false
	}
	slices.SortFunc(d.pieces, func(a, b ipv4FragmentPiece) int { return a.offset - b.offset })

	result := make([]byte, 0, len(d.header)+d.end)
	result = append(result, d.header...)
	pos := 0
	for _, piece := range d.pieces {
		if piece.offset != pos {
			return nil, false
		}
		result = append(result, piece.data...)
		pos += len(piece.data)
	}
	if pos != d.end {
		return nil, false
	}

	binary.BigEndian.PutUint16(result[2:4], uint16(len(result)))
	result[6], result[7], result[10], result[11] = 0, 0, 0, 0
	// Combine ECN across fragments: CE (bit 3) takes precedence over ECT(0) (bit 2).
	if d.ecnMask&(1<<ecnCE) != 0 {
		result[1] = result[1]&^3 | ecnCE
	} else if d.ecnMask&(1<<ecnECT0) != 0 {
		result[1] = result[1]&^3 | ecnECT0
	}
	binary.BigEndian.PutUint16(result[10:12], ipv4HeaderChecksum(result[:len(d.header)]))
	return result, true
}

func pcapProtocol41Filter(local, peer netip.Addr, mac net.HardwareAddr) string {
	filter := "not ether src " + mac.String() + " and (arp or (ip proto 41 and dst host " + local.String()
	if peer.IsValid() {
		filter += " and src host " + peer.String()
	}
	return filter + "))"
}
