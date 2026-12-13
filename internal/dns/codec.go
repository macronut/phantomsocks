package dns

import (
	"cmp"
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
	var scratch [maxDNSNameLength]byte
	qname := append(scratch[:0], buf[off:end]...)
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
		qname = append(qname, '.')
		qname = append(qname, buf[off:end]...)
		off = end
	}
	end = off + 4
	if end > bufLen {
		return "", 0, 0
	}

	qtype := int(binary.BigEndian.Uint16(buf[off : off+2]))
	return string(qname), qtype, end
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
	qname := make([]byte, len(name)+2)
	putQName(qname, name)
	return qname
}

// putQName writes into a zeroed buffer of len(name)+2 bytes.
func putQName(qname []byte, name string) {
	copy(qname[1:], name)
	o, l := 0, 0
	for i := 1; i <= len(name); i++ {
		if qname[i] == '.' {
			qname[o] = byte(l)
			l = 0
			o = i
		} else {
			l++
		}
	}
	qname[o] = byte(l)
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
	multiQuery := opts.Hints&HintMultiQuery != 0
	hasECS := opts.Hints&HintECS != 0
	nameOffset := 12
	if multiQuery {
		nameOffset += 6 // compression pointer, QTYPE and QCLASS
	}
	length := nameOffset + len(name) + 2
	size := length + 4
	if hasECS {
		size += len(opts.ECSRecord)
	}
	request := make([]byte, size)

	binary.BigEndian.PutUint16(request[:], id)      // ID
	binary.BigEndian.PutUint16(request[2:], 0x0100) // Flags
	if multiQuery {
		binary.BigEndian.PutUint16(request[4:], 2)       // QDCount
		binary.BigEndian.PutUint16(request[12:], 0xC012) // pointer to Question 2
		binary.BigEndian.PutUint16(request[14:], qtype)
		binary.BigEndian.PutUint16(request[16:], 1)
		qtype = cmp.Or(opts.QType2, qtype)
	} else {
		binary.BigEndian.PutUint16(request[4:], 1) // QDCount
	}
	putQName(request[nameOffset:length], name)
	binary.BigEndian.PutUint16(request[length:], qtype)
	binary.BigEndian.PutUint16(request[length+2:], 1)
	if hasECS {
		binary.BigEndian.PutUint16(request[10:], 1) // ARCount
		copy(request[length+4:], opts.ECSRecord)
	}
	return request
}
