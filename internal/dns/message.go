package dns

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net"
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

// RecordAddresses stores cached IP addresses with an expiration timestamp.
type RecordAddresses struct {
	TTL       int64
	Addresses []net.IP
}

// Records stores cached DNS data and FakeIP/HTTPS metadata for a domain.
type Records struct {
	Index    uint32
	ALPN     uint32
	IPv4Hint *RecordAddresses
	IPv6Hint *RecordAddresses
	CNAME    string
	ECH      []byte
}

// GetAnswers parses answer RRs from response and merges them into records.
func (records *Records) GetAnswers(response []byte, options ServerOptions) {
	RecordMutex.Lock()
	defer RecordMutex.Unlock()

	nsFilter := func(address net.IP) net.IP {
		if options.Hints&HintFilter == 0 {
			return address
		}
		if options.Hints&HintBadSubnet != 0 && options.BadSubnet.Contains(address) {
			slog.Debug("DNS bad address", "address", address)
			return nil
		}
		if options.Hints&HintPD != 0 {
			if options.HasPDPrefix {
				if ip4 := address.To4(); ip4 != nil {
					ip6 := make(net.IP, net.IPv6len)
					copy(ip6[:12], options.PDPrefix[:])
					copy(ip6[12:], ip4)
					return ip6
				}
			}
			address = net.ParseIP(options.PD + address.String())
		}
		return address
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
		v4Addrs []net.IP
		v4TTL   uint32
		v6Addrs []net.IP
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
			data := response[offset : offset+4]
			ip := net.IPv4(data[0], data[1], data[2], data[3])
			ip = nsFilter(ip).To4()
			if ip == nil {
				break
			}
			if len(v4Addrs) == 0 {
				v4TTL = ttl
			}
			v4Addrs = append(v4Addrs, ip)
		case qtypeAAAA:
			if offset+16 > responseLen {
				break
			}
			ip := net.IP(bytes.Clone(response[offset : offset+16]))
			ip = nsFilter(ip)
			if ip == nil {
				break
			}
			if len(v6Addrs) == 0 {
				v6TTL = ttl
			}
			v6Addrs = append(v6Addrs, ip)
		case qtypeHTTPS:
			offset += 3
			for offset+4 < responseLen {
				svcParamKey := binary.BigEndian.Uint16(response[offset : offset+2])
				offset += 2
				svcParamLen := int(binary.BigEndian.Uint16(response[offset : offset+2]))
				offset += 2
				svcParamEnd := offset + svcParamLen
				if svcParamEnd > responseLen {
					break
				}
				switch svcParamKey {
				case svcParamALPN:
					for offset+1 < svcParamEnd {
						alpnLen := int(response[offset])
						offset++
						if offset+alpnLen > svcParamEnd {
							break
						}
						alpn := string(response[offset : offset+alpnLen])
						offset += alpnLen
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
					var ipv4Hint []net.IP
					for offset+4 <= svcParamEnd {
						data := response[offset : offset+4]
						ipv4Hint = append(ipv4Hint, net.IPv4(data[0], data[1], data[2], data[3]))
						offset += 4
					}
					if len(ipv4Hint) > 0 {
						records.IPv4Hint = &RecordAddresses{TTL: int64(ttl) + now, Addresses: ipv4Hint}
					}
				case svcParamECH:
					records.ECH = make([]byte, svcParamLen)
					copy(records.ECH, response[offset:svcParamEnd])
				case svcParamIPv6Hint:
					var ipv6Hint []net.IP
					for offset+16 <= svcParamEnd {
						ip := net.IP(bytes.Clone(response[offset : offset+16]))
						ipv6Hint = append(ipv6Hint, ip)
						offset += 16
					}
					if len(ipv6Hint) > 0 {
						records.IPv6Hint = &RecordAddresses{TTL: int64(ttl) + now, Addresses: ipv6Hint}
					}
				}
				offset = svcParamEnd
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
		var ttl uint32
		if rec.TTL > 0 {
			ttl = uint32(rec.TTL - time.Now().Unix())
		}
		ttl = max(ttl, minTTL)

		count := 0
		totalLen := 0
		addresses := rec.Addresses
		for _, ip := range addresses {
			count++
			if ip.To4() != nil {
				totalLen += 16
			} else {
				totalLen += 28
			}
		}

		if count == 0 {
			return 0, []byte{}
		}
		packet := make([]byte, prefix+totalLen)
		answers := packet[prefix:]
		length := 0
		for i := 0; i < count; i++ {
			ip := addresses[i]
			if ip4 := ip.To4(); ip4 != nil {
				copy(answers[length:], []byte{0xC0, 0x0C, 0x00, 1, 0x00, 0x01})
				length += 6
				binary.BigEndian.PutUint32(answers[length:], ttl)
				length += 4
				copy(answers[length:], []byte{0x00, 0x04})
				length += 2
				copy(answers[length:], ip4)
				length += 4
			} else {
				copy(answers[length:], []byte{0xC0, 0x0C, 0x00, 28, 0x00, 0x01})
				length += 6
				binary.BigEndian.PutUint32(answers[length:], ttl)
				length += 4
				copy(answers[length:], []byte{0x00, 0x10})
				length += 2
				copy(answers[length:], ip)
				length += 16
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

		echLen := len(records.ECH)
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
			for _, ip := range records.IPv4Hint.Addresses {
				ip4 := ip.To4()
				if ip4 == nil {
					slog.Warn("DNS IPv4Hint address is not IPv4", "ip", ip)
					return 0, nil
				}
				copy(answers[length:], ip4)
				length += 4
			}
		}

		if echLen > 0 {
			copy(answers[length:], []byte{0, 5})
			length += 2
			binary.BigEndian.PutUint16(answers[length:], uint16(echLen))
			length += 2
			copy(answers[length:], records.ECH)
			length += echLen
		}

		if v6Count > 0 {
			copy(answers[length:], []byte{0, 6})
			length += 2
			binary.BigEndian.PutUint16(answers[length:], uint16(v6Count*16))
			length += 2
			for _, ip := range records.IPv6Hint.Addresses {
				copy(answers[length:], ip.To16())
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

// BuildResponse constructs a wire DNS response for request from records.
func (records *Records) BuildResponse(request []byte, qtype int, minTTL uint32) []byte {
	RecordMutex.RLock()
	defer RecordMutex.RUnlock()

	length := len(request)

	if records.Index > 0 {
		extra := 0
		switch qtype {
		case qtypeA:
			extra = 16
		case qtypeAAAA:
			return BuildNodata(request, minTTL)
		case qtypeHTTPS:
			// Fixed fields, maximum ALPN list, IPv4 hint and optional ECH.
			extra = 15 + 16 + 8 + 4 + len(records.ECH)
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

			echLen := len(records.ECH)
			if echLen > 0 {
				copy(response[length:], []byte{0, 5})
				length += 2
				binary.BigEndian.PutUint16(response[length:], uint16(echLen))
				length += 2
				copy(response[length:], records.ECH)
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
