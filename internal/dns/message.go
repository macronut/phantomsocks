package dns

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"time"
)

// ALPN hint bit flags shared with outbound DNS hints.
const (
	ALPNHTTPS = 0x1 << 0
	ALPNHTTP2 = 0x1 << 1
	ALPNHTTP3 = 0x1 << 2
)

const (
	qtypeA     = 1
	qtypeCNAME = 5
	qtypeAAAA  = 28
	qtypeHTTPS = 65

	svcParamALPN     = 1
	svcParamIPv4Hint = 4
	svcParamECH      = 5
	svcParamIPv6Hint = 6
)

// PermanentTTL marks static/non-expiring DNS records and ECH entries.
const PermanentTTL int64 = math.MaxInt64

// RecordAddresses stores cached IP addresses with an expiration timestamp.
type RecordAddresses struct {
	TTL       int64
	Addresses []netip.Addr
}

// NetIPFromAddr converts a netip.Addr to a freshly allocated net.IP (nil when invalid).
func NetIPFromAddr(a netip.Addr) net.IP {
	if !a.IsValid() {
		return nil
	}
	return net.IP(a.Unmap().AsSlice())
}

// NetIPs converts stored compact addresses into a slice of net.IP values.
func (r *RecordAddresses) NetIPs() []net.IP {
	if r == nil {
		return nil
	}
	if len(r.Addresses) == 0 {
		return []net.IP{}
	}
	out := make([]net.IP, len(r.Addresses))
	for i, a := range r.Addresses {
		out[i] = NetIPFromAddr(a)
	}
	return out
}

// RecordECH stores cached ECH config bytes with an expiration timestamp.
type RecordECH struct {
	TTL  int64
	Data []byte
}

// Records stores cached DNS data and FakeIP/HTTPS metadata for a domain.
type Records struct {
	Index    uint32
	ALPN     uint32
	IPv4Hint *RecordAddresses
	IPv6Hint *RecordAddresses
	CNAME    string
	ECH      *RecordECH
}

// GetAnswers parses answer RRs from response and merges them into records.
func (records *Records) GetAnswers(response []byte, options ServerOptions) {
	RecordMutex.Lock()
	defer RecordMutex.Unlock()

	nsFilter := func(addr netip.Addr) netip.Addr {
		if options.Hints&HintFilter == 0 {
			return addr
		}
		if options.Hints&HintBadSubnet != 0 {
			if addr.Is4() {
				a4 := addr.As4()
				if options.BadSubnet.Contains(a4[:]) {
					slog.Debug("DNS bad address", "address", addr)
					return netip.Addr{}
				}
			} else {
				a16 := addr.As16()
				if options.BadSubnet.Contains(a16[:]) {
					slog.Debug("DNS bad address", "address", addr)
					return netip.Addr{}
				}
			}
		}
		if options.Hints&HintPD != 0 {
			if options.HasPDPrefix && addr.Is4() {
				var b [16]byte
				copy(b[:12], options.PDPrefix[:])
				a4 := addr.As4()
				copy(b[12:], a4[:])
				return netip.AddrFrom16(b)
			}
			parsed, err := netip.ParseAddr(options.PD + addr.String())
			if err != nil {
				return netip.Addr{}
			}
			return parsed.Unmap()
		}
		return addr
	}

	responseLen := len(response)
	offset := 12
	if offset > responseLen {
		return
	}

	qdCount := int(binary.BigEndian.Uint16(response[4:6]))
	anCount := int(binary.BigEndian.Uint16(response[6:8]))
	if anCount == 0 {
		return
	}

	for range qdCount {
		nextOffset := GetNameOffset(response, offset)
		if nextOffset == 0 {
			return
		}
		offset = nextOffset + 4
	}

	var (
		cname   string
		v4Addrs []netip.Addr
		v4TTL   uint32
		v6Addrs []netip.Addr
		v6TTL   uint32
	)
	now := time.Now().Unix()
	for range anCount {
		nextOffset := GetNameOffset(response, offset)
		if nextOffset == 0 {
			break
		}
		offset = nextOffset
		if offset+2 > responseLen {
			break
		}
		aType := binary.BigEndian.Uint16(response[offset : offset+2])
		offset += 4
		if offset+4 > responseLen {
			break
		}
		ttl := max(binary.BigEndian.Uint32(response[offset:offset+4]), LoadMinTTL())

		offset += 4
		if offset+2 > responseLen {
			break
		}
		dataLen := binary.BigEndian.Uint16(response[offset : offset+2])
		offset += 2

		switch aType {
		case qtypeA:
			if offset+4 > responseLen {
				break
			}
			addr := nsFilter(netip.AddrFrom4([4]byte(response[offset : offset+4])))
			if !addr.Is4() {
				break
			}
			if len(v4Addrs) == 0 {
				v4TTL = ttl
			}
			v4Addrs = append(v4Addrs, addr)
		case qtypeAAAA:
			if offset+16 > responseLen {
				break
			}
			addr := nsFilter(netip.AddrFrom16([16]byte(response[offset : offset+16])))
			if !addr.IsValid() {
				break
			}
			if len(v6Addrs) == 0 {
				v6TTL = ttl
			}
			v6Addrs = append(v6Addrs, addr)
		case qtypeHTTPS:
			rrEnd := min(offset+int(dataLen), responseLen)
			p := offset + 3
			for p+4 <= rrEnd {
				svcParamKey := binary.BigEndian.Uint16(response[p : p+2])
				p += 2
				svcParamLen := int(binary.BigEndian.Uint16(response[p : p+2]))
				p += 2
				svcParamEnd := p + svcParamLen
				if svcParamEnd > rrEnd {
					break
				}
				switch svcParamKey {
				case svcParamALPN:
					for p+1 < svcParamEnd {
						alpnLen := int(response[p])
						p++
						if p+alpnLen > svcParamEnd {
							break
						}
						alpn := string(response[p : p+alpnLen])
						p += alpnLen
						switch alpn {
						case "http/1.1":
							records.ALPN |= ALPNHTTPS
						case "h2":
							records.ALPN |= ALPNHTTP2
						case "h3":
							records.ALPN |= ALPNHTTP3
						}
					}
				case svcParamIPv4Hint:
					var ipv4Hint []netip.Addr
					for p+4 <= svcParamEnd {
						ipv4Hint = append(ipv4Hint, netip.AddrFrom4([4]byte(response[p:p+4])))
						p += 4
					}
					if len(ipv4Hint) > 0 {
						records.IPv4Hint = &RecordAddresses{TTL: int64(ttl) + now, Addresses: ipv4Hint}
					}
				case svcParamECH:
					if records.ECH == nil || records.ECH.TTL != PermanentTTL {
						records.ECH = &RecordECH{
							TTL:  int64(ttl) + now,
							Data: bytes.Clone(response[p:svcParamEnd]),
						}
					}
				case svcParamIPv6Hint:
					var ipv6Hint []netip.Addr
					for p+16 <= svcParamEnd {
						ipv6Hint = append(ipv6Hint, netip.AddrFrom16([16]byte(response[p:p+16])))
						p += 16
					}
					if len(ipv6Hint) > 0 {
						records.IPv6Hint = &RecordAddresses{TTL: int64(ttl) + now, Addresses: ipv6Hint}
					}
				}
				p = svcParamEnd
			}
		case qtypeCNAME:
			cname, _ = GetName(response, offset)
			slog.Debug("DNS CNAME", "cname", cname)
		}

		offset += int(dataLen)
	}
	if len(v4Addrs) > 0 {
		records.IPv4Hint = &RecordAddresses{TTL: int64(v4TTL) + now, Addresses: v4Addrs}
	}
	if len(v6Addrs) > 0 {
		records.IPv6Hint = &RecordAddresses{TTL: int64(v6TTL) + now, Addresses: v6Addrs}
	}
}

// Reserve prefix bytes so BuildResponse can prepend the question without copying answers.
func (records *Records) packAnswersLocked(qtype int, minTTL uint32, prefix int) (int, []byte) {
	packA := func(rec *RecordAddresses) (int, []byte) {
		addresses := rec.Addresses
		count := len(addresses)
		if count == 0 {
			return 0, []byte{}
		}
		var ttl uint32
		if rec.TTL > 0 && rec.TTL < PermanentTTL {
			if rem := rec.TTL - time.Now().Unix(); rem > 0 {
				ttl = uint32(rem)
			}
		}
		ttl = max(ttl, minTTL)

		totalLen := 0
		for _, addr := range addresses {
			if addr.Unmap().Is4() {
				totalLen += 16
			} else {
				totalLen += 28
			}
		}

		packet := make([]byte, prefix+totalLen)
		answers := packet[prefix:]
		length := 0
		for _, addr := range addresses {
			addr = addr.Unmap()
			if addr.Is4() {
				a4 := addr.As4()
				answers[length], answers[length+1] = 0xC0, 0x0C
				answers[length+2], answers[length+3] = 0x00, 1
				answers[length+4], answers[length+5] = 0x00, 0x01
				binary.BigEndian.PutUint32(answers[length+6:], ttl)
				answers[length+10], answers[length+11] = 0x00, 0x04
				copy(answers[length+12:], a4[:])
				length += 16
			} else {
				a16 := addr.As16()
				answers[length], answers[length+1] = 0xC0, 0x0C
				answers[length+2], answers[length+3] = 0x00, 28
				answers[length+4], answers[length+5] = 0x00, 0x01
				binary.BigEndian.PutUint32(answers[length+6:], ttl)
				answers[length+10], answers[length+11] = 0x00, 0x10
				copy(answers[length+12:], a16[:])
				length += 28
			}
		}

		return count, packet
	}

	switch qtype {
	case qtypeA:
		if records.IPv4Hint == nil {
			return 0, nil
		}
		return packA(records.IPv4Hint)
	case qtypeAAAA:
		if records.IPv6Hint == nil {
			return 0, nil
		}
		return packA(records.IPv6Hint)
	case qtypeHTTPS:
		totalLen := 15

		if records.ALPN&(ALPNHTTPS|ALPNHTTP3) != 0 {
			totalLen += 4
			if records.ALPN&ALPNHTTP3 != 0 {
				totalLen += 3
			}
			if records.ALPN&ALPNHTTPS != 0 {
				totalLen += 3
			}
		}

		v4Count := 0
		if records.IPv4Hint != nil {
			v4Count = len(records.IPv4Hint.Addresses)
			if v4Count > 0 {
				totalLen += 4 + v4Count*4
			}
		}

		ech := records.activeECH(time.Now().Unix())
		echLen := len(ech)
		if echLen > 0 {
			totalLen += 4 + echLen
		}

		v6Count := 0
		if records.IPv6Hint != nil {
			v6Count = len(records.IPv6Hint.Addresses)
			if v6Count > 0 {
				totalLen += 4 + v6Count*16
			}
		}

		if totalLen == 15 || totalLen-12 > 65535 {
			return 0, nil
		}

		packet := make([]byte, prefix+totalLen)
		answers := packet[prefix:]
		copy(answers, []byte{0xC0, 0x0C, 0x00, 65, 0x00, 0x01})
		binary.BigEndian.PutUint32(answers[6:], minTTL)
		binary.BigEndian.PutUint16(answers[10:], uint16(totalLen-12))
		binary.BigEndian.PutUint16(answers[12:], 1)
		answers[14] = 0
		length := 15

		if records.ALPN&(ALPNHTTPS|ALPNHTTP3) != 0 {
			copy(answers[length:], []byte{0, 1, 0, 0})
			svcLenOffset := length + 2
			length += 4
			if records.ALPN&ALPNHTTP3 != 0 {
				copy(answers[length:], []byte{2, 0x68, 0x33})
				length += 3
			}
			if records.ALPN&ALPNHTTPS != 0 {
				copy(answers[length:], []byte{2, 0x68, 0x32})
				length += 3
			}
			binary.BigEndian.PutUint16(answers[svcLenOffset:], uint16(length-svcLenOffset-2))
		}

		if v4Count > 0 {
			copy(answers[length:], []byte{0, 4})
			length += 2
			binary.BigEndian.PutUint16(answers[length:], uint16(v4Count*4))
			length += 2
			for _, addr := range records.IPv4Hint.Addresses {
				addr = addr.Unmap()
				if !addr.Is4() {
					slog.Warn("DNS IPv4Hint address is not IPv4", "ip", addr)
					return 0, nil
				}
				a4 := addr.As4()
				copy(answers[length:], a4[:])
				length += 4
			}
		}

		if echLen > 0 {
			copy(answers[length:], []byte{0, 5})
			length += 2
			binary.BigEndian.PutUint16(answers[length:], uint16(echLen))
			length += 2
			copy(answers[length:], ech)
			length += echLen
		}

		if v6Count > 0 {
			copy(answers[length:], []byte{0, 6})
			length += 2
			binary.BigEndian.PutUint16(answers[length:], uint16(v6Count*16))
			length += 2
			for _, addr := range records.IPv6Hint.Addresses {
				a16 := addr.As16()
				copy(answers[length:], a16[:])
				length += 16
			}
		}

		return 1, packet
	}

	return 0, nil
}

// PackAnswers encodes answer records for qtype under RecordMutex.
func (records *Records) PackAnswers(qtype int, minTTL uint32) (int, []byte) {
	RecordMutex.RLock()
	defer RecordMutex.RUnlock()

	return records.packAnswersLocked(qtype, minTTL, 0)
}

// BuildServfail builds a SERVFAIL response for request.
func BuildServfail(request []byte) []byte {
	if len(request) < 12 {
		return nil
	}
	response := bytes.Clone(request)
	response[2] = 0x81
	response[3] = 0x82
	return response
}

// BuildNodata builds a NODATA response with a root SOA authority record.
func BuildNodata(request []byte, ttl uint32) []byte {
	length := len(request)
	response := make([]byte, length+75)
	copy(response, request)
	response[2] = 0x81
	response[3] = 0x80
	binary.BigEndian.PutUint16(response[8:], 1)
	copy(response[length:], []byte{
		0x00, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x61, 0x0c, 0x72, 0x6f,
		0x6f, 0x74, 0x2d, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0x73, 0x03, 0x6e, 0x65, 0x74, 0x00, 0x05,
		0x6e, 0x73, 0x74, 0x6c, 0x64, 0x0c, 0x76, 0x65, 0x72, 0x69, 0x73, 0x69, 0x67, 0x6e, 0x2d, 0x67,
		0x72, 0x73, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x78, 0xa4, 0x92, 0x64, 0x00, 0x00, 0x07, 0x08, 0x00,
		0x00, 0x03, 0x84, 0x00, 0x09, 0x3a, 0x80, 0x00, 0x00, 0x00, 0x00,
	})
	binary.BigEndian.PutUint32(response[length+5:], ttl)
	binary.BigEndian.PutUint32(response[length+71:], ttl)
	return response
}

// BuildNxdomain builds an NXDOMAIN response with a root SOA authority record.
func BuildNxdomain(request []byte, ttl uint32) []byte {
	response := BuildNodata(request, ttl)
	response[3] = 0x83
	return response
}

func (records *Records) activeECH(now int64) []byte {
	if records.ECH != nil && len(records.ECH.Data) > 0 && records.ECH.TTL > now {
		return records.ECH.Data
	}
	return nil
}

// BuildResponse constructs a wire DNS response for request from records.
func (records *Records) BuildResponse(request []byte, qtype int, minTTL uint32) []byte {
	RecordMutex.RLock()
	defer RecordMutex.RUnlock()

	length := len(request)

	if records.Index > 0 {
		var ech []byte
		extra := 0
		switch qtype {
		case qtypeA:
			extra = 16
		case qtypeAAAA:
			return BuildNodata(request, minTTL)
		case qtypeHTTPS:
			ech = records.activeECH(time.Now().Unix())
			// Fixed fields, maximum ALPN list, IPv4 hint and optional ECH.
			extra = 15 + 16 + 8 + 4 + len(ech)
		}
		response := make([]byte, length+extra)
		copy(response, request)
		response[2] = 0x81
		response[3] = 0x80

		switch qtype {
		case qtypeA:
			fakeIP := FakeIPv4(records.Index)
			answer := []byte{
				0xC0, 0x0C, 0x00, qtypeA,
				0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x04,
				fakeIP[0], fakeIP[1], fakeIP[2], fakeIP[3],
			}
			copy(response[length:], answer)
			length += 16
			binary.BigEndian.PutUint16(response[6:], 1)
		case qtypeHTTPS:
			if records.ALPN&(ALPNHTTPS|ALPNHTTP2|ALPNHTTP3) == 0 {
				return response[:length]
			}

			copy(response[length:], []byte{0xC0, 0x0C, 0x00, 65, 0, 1, 0, 0, 0, 16, 0, 0, 0, 1, 0})
			dataLenOffset := length + 10
			length += 15
			if records.ALPN&(ALPNHTTP2|ALPNHTTP3) != 0 {
				copy(response[length:], []byte{0, 1, 0, 0})
				svcLenOffset := length + 2
				length += 4
				if records.ALPN&ALPNHTTP3 != 0 {
					copy(response[length:], []byte{2, 0x68, 0x33})
					length += 3
					copy(response[length:], []byte{5, 0x68, 0x33, 0x2d, 0x32, 0x39})
					length += 6
				}
				if records.ALPN&ALPNHTTP2 != 0 {
					copy(response[length:], []byte{2, 0x68, 0x32})
					length += 3
				}
				binary.BigEndian.PutUint16(response[svcLenOffset:], uint16(length-svcLenOffset-2))
			}

			fakeIP := FakeIPv4(records.Index)
			copy(response[length:], []byte{0, 4, 0, 4, fakeIP[0], fakeIP[1], fakeIP[2], fakeIP[3]})
			length += 8

			echLen := len(ech)
			if echLen > 0 {
				copy(response[length:], []byte{0, 5})
				length += 2
				binary.BigEndian.PutUint16(response[length:], uint16(echLen))
				length += 2
				copy(response[length:], ech)
				length += echLen
			}

			binary.BigEndian.PutUint16(response[6:], 1)
			binary.BigEndian.PutUint16(response[dataLenOffset:], uint16(length-dataLenOffset-2))
		}

		return response[:length]
	}

	count, response := records.packAnswersLocked(qtype, minTTL, length)
	if count == 0 {
		return BuildNodata(request, minTTL)
	}

	copy(response, request)
	response[2] = 0x81
	response[3] = 0x80
	binary.BigEndian.PutUint16(response[6:], uint16(count))
	return response
}
