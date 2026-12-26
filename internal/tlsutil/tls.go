package tlsutil

import (
	"encoding/binary"
	"io"
	"slices"
)

const (
	tlsRecordHandshake      byte   = 0x16
	tlsHandshakeClientHello byte   = 0x01
	tlsClientHelloRandomEnd int    = 11 + 32
	tlsExtServerName        uint16 = 0
	tlsExtSupportedVersions uint16 = 43
	tlsExtECH               uint16 = 65037
)

func isTLSRecordHeader(header []byte) bool {
	if len(header) < 5 || header[0] != tlsRecordHandshake {
		return false
	}
	version := binary.BigEndian.Uint16(header[1:3])
	return version&0xFFF8 == 0x0300
}

// clientHelloExtensionsRange locates the [start, end) byte bounds of a ClientHello's
// extensions list inside header, returning ok=false if header is malformed or truncated.
func clientHelloExtensionsRange(header []byte) (start, end int, ok bool) {
	headerLen := len(header)
	offset := tlsClientHelloRandomEnd
	if offset+1 > headerLen || !isTLSRecordHeader(header) {
		return 0, 0, false
	}
	recordLen := binary.BigEndian.Uint16(header[3:5])
	if headerLen <= int(recordLen)-5 {
		return 0, 0, false
	}

	sessionIDLen := header[offset]
	offset += 1 + int(sessionIDLen)
	if offset+2 > headerLen {
		return 0, 0, false
	}
	cipherSuitesLen := binary.BigEndian.Uint16(header[offset : offset+2])
	offset += 2 + int(cipherSuitesLen)
	if offset >= headerLen {
		return 0, 0, false
	}
	compressionMethodsLen := header[offset]
	offset += 1 + int(compressionMethodsLen)
	if offset+4 > headerLen {
		return 0, 0, false
	}
	extensionsLen := binary.BigEndian.Uint16(header[offset : offset+2])
	offset += 2
	extensionsEnd := offset + int(extensionsLen)
	if extensionsEnd > headerLen {
		return 0, 0, false
	}
	return offset, extensionsEnd, true
}

// ReadClientHello completes a potentially multi-record ClientHello without
// changing record boundaries or dropping bytes already read after the hello.
func ReadClientHello(r io.Reader, data []byte) ([]byte, error) {
	const limit = 128 << 10
	fill := func(end int) error {
		if end <= len(data) {
			return nil
		}
		if end > limit {
			return io.ErrShortBuffer
		}
		start := len(data)
		data = slices.Grow(data, end-start)[:end]
		n, err := io.ReadFull(r, data[start:])
		data = data[:start+n]
		return err
	}
	var handshake [4]byte
	for pos, total := 0, 0; ; {
		if err := fill(pos + 5); err != nil {
			return data, err
		}
		if !isTLSRecordHeader(data[pos:]) {
			return data, nil
		}
		size := int(binary.BigEndian.Uint16(data[pos+3:]))
		if size == 0 || size > 16384 {
			return data, nil
		}
		end := pos + 5 + size
		if err := fill(end); err != nil {
			return data, err
		}
		if total < 4 {
			copy(handshake[total:], data[pos+5:end])
		}
		total += size
		if handshake[0] != tlsHandshakeClientHello {
			return data, nil
		}
		if total >= 4 {
			want := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if want > limit-4 {
				return data, io.ErrShortBuffer
			}
			if total >= 4+want {
				return data, nil
			}
		}
		pos = end
	}
}

// GetHelloLength returns the TLS ClientHello record payload length, or 0 if not a TLS handshake record.
func GetHelloLength(header []byte) int {
	if tlsClientHelloRandomEnd+1 > len(header) || !isTLSRecordHeader(header) {
		return 0
	}
	return int(binary.BigEndian.Uint16(header[3:5]))
}

// GetSNI locates the SNI hostname byte range in a TLS ClientHello record and reports whether ECH is present.
func GetSNI(header []byte) (offset, length int, ech bool) {
	offset, extensionsEnd, ok := clientHelloExtensionsRange(header)
	if !ok {
		return 0, 0, false
	}
	headerLen := len(header)
	for offset < extensionsEnd {
		if offset+4 > headerLen {
			return 0, 0, false
		}
		extType := binary.BigEndian.Uint16(header[offset : offset+2])
		offset += 2
		extLen := binary.BigEndian.Uint16(header[offset : offset+2])
		offset += 2
		switch extType {
		case tlsExtServerName:
			if offset+5 > headerLen {
				return 0, 0, ech
			}
			offset += 3
			serverNameLen := int(binary.BigEndian.Uint16(header[offset : offset+2]))
			offset += 2
			if offset+serverNameLen > headerLen {
				return 0, 0, ech
			}
			return offset, serverNameLen, ech
		case tlsExtECH:
			ech = true
		}
		offset += int(extLen)
	}
	return 0, 0, ech
}

// GetTLSVersion returns the highest TLS version advertised in a ClientHello record.
func GetTLSVersion(header []byte) uint16 {
	headerLen := len(header)
	if tlsClientHelloRandomEnd+1 > headerLen || !isTLSRecordHeader(header) {
		return 0
	}
	version := binary.BigEndian.Uint16(header[1:3])
	recordLen := binary.BigEndian.Uint16(header[3:5])
	if headerLen <= int(recordLen)-5 {
		return version
	}
	if header[5] != tlsHandshakeClientHello {
		return version
	}
	handshakeLen := int(binary.BigEndian.Uint32(header[5:9]) & 0xFFFFFF)
	if handshakeLen > headerLen-9 {
		return version
	}
	version = binary.BigEndian.Uint16(header[9:11])
	if version&0xFFF8 != 0x0300 {
		return version
	}

	offset, extensionsEnd, ok := clientHelloExtensionsRange(header)
	if !ok {
		return version
	}
	for offset < extensionsEnd {
		if offset+4 > headerLen {
			return version
		}
		extType := binary.BigEndian.Uint16(header[offset : offset+2])
		offset += 2
		extLen := binary.BigEndian.Uint16(header[offset : offset+2])
		offset += 2
		if extType == tlsExtSupportedVersions {
			if extLen == 0 || offset+int(extLen) > extensionsEnd {
				return version
			}
			extEnd := offset + int(extLen)
			supportedVersionsLen := min(int(header[offset]), extEnd-offset-1)
			for i := range supportedVersionsLen / 2 {
				versionOffset := offset + 1 + i*2
				supportedVersion := binary.BigEndian.Uint16(header[versionOffset : versionOffset+2])
				if supportedVersion < 0x0FFF && supportedVersion > version {
					version = supportedVersion
				}
			}
			return version
		}
		offset += int(extLen)
	}

	return version
}

// FragmentOptions configures TLS ClientHello record-layer fragmentation.
type FragmentOptions struct {
	SplitSNI     bool // split around the SNI midpoint (tls-frag)
	SubHeader    bool // make first record < 4 bytes, splitting inside the 4-byte Handshake header (tls-subfrag)
	DiffVersions bool // use 0x0303 for the first record and 0x0301 for subsequent records (tls-diffver)
}

// FragmentClientHello splits a TLS ClientHello record according to opts and returns
// the fragmented bytes along with the updated SNI start offset.
func FragmentClientHello(header []byte, offset, length int, opts FragmentOptions) ([]byte, int) {
	if !opts.SplitSNI && !opts.SubHeader && !opts.DiffVersions {
		return header, offset
	}
	if len(header) < 9 || !isTLSRecordHeader(header) {
		return header, offset
	}
	recordLen := int(binary.BigEndian.Uint16(header[3:5]))
	recordEnd := 5 + recordLen
	if recordLen < 4 || recordEnd > len(header) || header[5] != tlsHandshakeClientHello {
		return header, offset
	}

	payload := header[5:recordEnd]
	payloadLen := len(payload)

	sniSplit := payloadLen / 2
	if length > 0 && offset >= 5 && offset+length <= recordEnd {
		sniSplit = (offset - 5) + length/2
	}

	var cuts []int
	addCut := func(pos int) {
		if pos <= 0 || pos >= payloadLen {
			return
		}
		if len(cuts) > 0 && pos <= cuts[len(cuts)-1] {
			return
		}
		cuts = append(cuts, pos)
	}

	switch {
	case opts.SubHeader && opts.SplitSNI:
		addCut(2)
		addCut(sniSplit)
	case opts.SubHeader:
		addCut(2)
	case opts.SplitSNI:
		firstCut := max((sniSplit+5)/2-5, 1)
		addCut(firstCut)
		addCut(sniSplit)
	case opts.DiffVersions:
		addCut(sniSplit)
	}

	if len(cuts) == 0 {
		return header, offset
	}

	trailing := header[recordEnd:]
	out := make([]byte, 0, len(header)+5*len(cuts))

	appendRecord := func(idx int, chunk []byte) {
		verHi, verLo := header[1], header[2]
		if opts.DiffVersions {
			verHi = 0x03
			if idx == 0 {
				verLo = 0x03
			} else {
				verLo = 0x01
			}
		}
		var recHdr [5]byte
		recHdr[0] = header[0]
		recHdr[1] = verHi
		recHdr[2] = verLo
		binary.BigEndian.PutUint16(recHdr[3:5], uint16(len(chunk)))
		out = append(out, recHdr[:]...)
		out = append(out, chunk...)
	}

	prev := 0
	for i, cut := range cuts {
		appendRecord(i, payload[prev:cut])
		prev = cut
	}
	appendRecord(len(cuts), payload[prev:])
	out = append(out, trailing...)

	newOffset := offset
	if length > 0 && offset >= 5 {
		if opts.SplitSNI {
			// Match legacy TLSFragment offset (+2) so cut (= offset + length/2)
			// lands 3 bytes before Record 3's header (inside Record 2's SNI prefix).
			newOffset = offset + 2
		} else {
			payloadSNIStart := offset - 5
			for _, cut := range cuts {
				if cut <= payloadSNIStart {
					newOffset += 5
				}
			}
		}
	}
	return out, newOffset
}
