package dns

import (
	"encoding/binary"
	"net"
	"strings"
)

// GetQName parses the first question's domain name, QTYPE, and question end offset from buf.
func GetQName(buf []byte) (string, int, int) {
	bufLen := len(buf)
	if bufLen < 13 {
		return "", 0, 0
	}
	const maxDNSNameLength = 255
	nameStart := 12
	length := buf[12]
	off := 13
	end := off + int(length)
	wireNameLength := end - nameStart
	if length > 63 || end > bufLen || wireNameLength >= maxDNSNameLength {
		return "", 0, 0
	}
	var qname strings.Builder
	qname.Write(buf[off:end])
	off = end

	for {
		if off >= bufLen {
			return "", 0, 0
		}
		length := buf[off]
		off++
		wireNameLength++
		if length > 63 {
			return "", 0, 0
		}
		if length == 0x00 {
			if wireNameLength > maxDNSNameLength {
				return "", 0, 0
			}
			break
		}
		end := off + int(length)
		wireNameLength += int(length)
		if end > bufLen || wireNameLength >= maxDNSNameLength {
			return "", 0, 0
		}
		qname.WriteByte('.')
		qname.Write(buf[off:end])
		off = end
	}
	end = off + 4
	if end > bufLen {
		return "", 0, 0
	}

	qtype := int(binary.BigEndian.Uint16(buf[off : off+2]))
	return qname.String(), qtype, end
}

// GetName decodes a (possibly compressed) DNS domain name starting at offset.
func GetName(buf []byte, offset int) (string, int) {
	name, next, ok := decodeName(buf, offset, 0)
	if !ok {
		return "", next
	}
	return name, next
}

func decodeName(buf []byte, offset, depth int) (string, int, bool) {
	const maxCompressionPointers = 16
	if offset < 0 || offset >= len(buf) || depth > maxCompressionPointers {
		return "", offset, false
	}
	var name strings.Builder
	for {
		if offset >= len(buf) {
			return "", offset, false
		}
		length := int(buf[offset])
		offset++
		if length == 0 {
			break
		}
		if length&0xC0 == 0xC0 {
			if offset >= len(buf) {
				return "", offset, false
			}
			ptrOffset := ((length & 0x3F) << 8) | int(buf[offset])
			ptrName, _, ok := decodeName(buf, ptrOffset, depth+1)
			if !ok {
				return "", offset + 1, false
			}
			if name.Len() > 0 && ptrName != "" {
				name.WriteByte('.')
			}
			name.WriteString(ptrName)
			return name.String(), offset + 1, true
		}
		if length > 63 || offset+length > len(buf) {
			return "", offset, false
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		name.Write(buf[offset : offset+length])
		offset += length
	}
	return name.String(), offset, true
}

// GetNameOffset skips past a DNS domain name starting at offset and returns the next offset, or 0 on error.
func GetNameOffset(response []byte, offset int) int {
	responseLen := len(response)

	for {
		if offset >= responseLen {
			return 0
		}
		length := response[offset]
		offset++
		if length == 0 {
			break
		}
		if length&0xC0 == 0xC0 {
			if offset >= responseLen {
				return 0
			}
			offset++
			break
		}
		if length > 63 {
			return 0
		}
		offset += int(length)
		if offset > responseLen {
			return 0
		}
	}

	return offset
}

// PackQName encodes a dotted domain name in DNS label wire format.
func PackQName(name string) []byte {
	length := strings.Count(name, "")
	qname := make([]byte, length+1)
	copy(qname[1:], name)
	o, l := 0, 0
	for i := 1; i < length; i++ {
		if qname[i] == '.' {
			qname[o] = byte(l)
			l = 0
			o = i
		} else {
			l++
		}
	}
	qname[o] = byte(l)

	return qname
}

// EncodeECSRecord pre-encodes an EDNS0 Client Subnet OPT RR for ecs.
// Returns nil if ecs is not a valid IP address.
func EncodeECSRecord(ecs string) []byte {
	ecsIP := net.ParseIP(ecs)
	if ecsIP == nil {
		return nil
	}

	var buf [26]byte
	buf[0] = 0                                 // Name (root)
	binary.BigEndian.PutUint16(buf[1:], 41)    // Type OPT
	binary.BigEndian.PutUint16(buf[3:], 4096)  // UDP Payload
	buf[5] = 0                                 // Higher bits in extended RCODE
	buf[6] = 0                                 // EDNS0 Version
	binary.BigEndian.PutUint16(buf[7:], 0x800) // Z

	if ecsIP4 := ecsIP.To4(); ecsIP4 != nil {
		binary.BigEndian.PutUint16(buf[9:], 11) // Length
		binary.BigEndian.PutUint16(buf[11:], 8) // Option Code (ECS)
		binary.BigEndian.PutUint16(buf[13:], 7) // Option Length
		binary.BigEndian.PutUint16(buf[15:], 1) // Family (IPv4)
		buf[17] = 24                            // Source Netmask
		buf[18] = 0                             // Scope Netmask
		copy(buf[19:], ecsIP4[:3])
		out := make([]byte, 22)
		copy(out, buf[:22])
		return out
	}

	binary.BigEndian.PutUint16(buf[9:], 15)  // Length
	binary.BigEndian.PutUint16(buf[11:], 8)  // Option Code (ECS)
	binary.BigEndian.PutUint16(buf[13:], 11) // Option Length
	binary.BigEndian.PutUint16(buf[15:], 2)  // Family (IPv6)
	buf[17] = 56                             // Source Netmask
	buf[18] = 0                              // Scope Netmask
	copy(buf[19:], ecsIP[:7])
	out := make([]byte, 26)
	copy(out, buf[:26])
	return out
}

// PackRequest builds a DNS wire query for name/qtype with optional ECS and secondary qtype.
func PackRequest(name string, qtype, id uint16, ecs string, qtype2 uint16) []byte {
	opts := ServerOptions{ECS: ecs, QType2: qtype2}
	opts.Compile()
	return PackRequestWithOptions(name, qtype, id, opts)
}

// PackRequestWithOptions builds a DNS wire query using precompiled ServerOptions hints and records.
func PackRequestWithOptions(name string, qtype, id uint16, opts ServerOptions) []byte {
	request := make([]byte, 512)

	multiQuery := opts.Hints&HintMultiQuery != 0
	hasECS := opts.Hints&HintECS != 0

	binary.BigEndian.PutUint16(request[:], id)      // ID
	binary.BigEndian.PutUint16(request[2:], 0x0100) // Flags
	if multiQuery {
		binary.BigEndian.PutUint16(request[4:], 2) // QDCount
	} else {
		binary.BigEndian.PutUint16(request[4:], 1) // QDCount
	}
	binary.BigEndian.PutUint16(request[6:], 0) // ANCount
	binary.BigEndian.PutUint16(request[8:], 0) // NSCount
	if hasECS {
		binary.BigEndian.PutUint16(request[10:], 1) // ARCount
	} else {
		binary.BigEndian.PutUint16(request[10:], 0) // ARCount
	}

	qname := PackQName(name)
	length := len(qname)

	if !multiQuery {
		copy(request[12:], qname)
		length += 12
		binary.BigEndian.PutUint16(request[length:], qtype)
		length += 2
		binary.BigEndian.PutUint16(request[length:], 0x01) // QClass
		length += 2
	} else {
		secondQType := qtype
		if opts.QType2 != 0 {
			secondQType = opts.QType2
		}
		length = 2
		binary.BigEndian.PutUint16(request[12:], 0xC012) // Forward compression pointer to offset 18 (Question 2 QNAME)
		length += 12
		binary.BigEndian.PutUint16(request[length:], qtype)
		length += 2
		binary.BigEndian.PutUint16(request[length:], 0x01) // QClass
		length += 2
		copy(request[length:], qname)
		length += len(qname)
		binary.BigEndian.PutUint16(request[length:], secondQType) // QType
		length += 2
		binary.BigEndian.PutUint16(request[length:], 0x01) // QClass
		length += 2
	}

	if hasECS {
		copy(request[length:], opts.ECSRecord)
		length += len(opts.ECSRecord)
	}

	return request[:length]
}
