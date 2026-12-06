package quic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log/slog"
)

func extractCryptoStream(frames []byte) ([]byte, error) {
	var stream []byte
	for off := 0; off < len(frames); {
		start := off
		frameType := frames[start]
		end, err := frameEnd(frames, start)
		if err != nil {
			return nil, err
		}
		off = end
		if frameType != quicFrameCrypto {
			continue
		}
		pos := start + 1
		offset, err := varintAt(frames, &pos)
		if err != nil {
			return nil, err
		}
		length, err := varintAt(frames, &pos)
		if err != nil || length > uint64(end-pos) {
			return nil, errors.New("short crypto frame")
		}
		streamEnd := offset + length
		if streamEnd < offset || streamEnd > UDPPacketSize {
			return nil, errors.New("invalid crypto frame range")
		}
		if int(streamEnd) > len(stream) {
			extended := make([]byte, int(streamEnd))
			copy(extended, stream)
			stream = extended
		}
		copy(stream[int(offset):], frames[pos:pos+int(length)])
	}
	return stream, nil
}

func clientHelloComplete(clientHello []byte) bool {
	if len(clientHello) < 4 || clientHello[0] != tlsHandshakeClientHello {
		return false
	}
	bodyLen := int(clientHello[1])<<16 | int(clientHello[2])<<8 | int(clientHello[3])
	if bodyLen < 0 {
		return false
	}
	return len(clientHello) >= 4+bodyLen
}

func sniHostNameRange(clientHello []byte) (offset, length int, ok bool) {
	headerLen := len(clientHello)
	offset = 4 + 2 + 32
	if offset+1 > headerLen || clientHello[0] != tlsHandshakeClientHello {
		return 0, 0, false
	}
	sessionIDLen := clientHello[offset]
	offset += 1 + int(sessionIDLen)
	if offset+2 > headerLen {
		return 0, 0, false
	}
	cipherSuitesLen := binary.BigEndian.Uint16(clientHello[offset : offset+2])
	offset += 2 + int(cipherSuitesLen)
	if offset+1 > headerLen {
		return 0, 0, false
	}
	compressionMethodsLen := clientHello[offset]
	offset += 1 + int(compressionMethodsLen)
	if offset+2 > headerLen {
		return 0, 0, false
	}
	extensionsLen := binary.BigEndian.Uint16(clientHello[offset : offset+2])
	offset += 2
	extensionsEnd := min(offset+int(extensionsLen), headerLen)
	for offset+4 <= extensionsEnd {
		extType := binary.BigEndian.Uint16(clientHello[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(clientHello[offset+2 : offset+4]))
		offset += 4
		extEnd := offset + extLen
		if extEnd > extensionsEnd {
			return 0, 0, false
		}
		if extType == 0 && extLen >= 5 {
			serverNameLen := int(binary.BigEndian.Uint16(clientHello[offset+3 : offset+5]))
			nameStart := offset + 5
			if serverNameLen > 0 && nameStart+serverNameLen <= extEnd {
				return nameStart, serverNameLen, true
			}
			return 0, 0, false
		}
		offset = extEnd
	}
	return 0, 0, false
}

func getIETFQUICSNI(b []byte) string {
	if GetVersion(b) == 0 {
		return ""
	}
	var collector Collector
	sni, _, err := collector.Add(b)
	if err != nil {
		slog.Debug("QUIC Initial", "err", err)
		return ""
	}
	return sni
}

func getGQUIC043SNI(b []byte) string {
	if len(b) <= 23 || string(b[9:13]) != "Q043" {
		return ""
	}
	if len(b) <= 26 || b[26] != 0xa0 {
		return ""
	}
	if len(b) <= 38 || string(b[30:34]) != "CHLO" {
		return ""
	}
	return getGQUICCHLOSNI(b, 38, 34)
}

func getGQUIC046SNI(b []byte) string {
	if len(b) <= 31 || b[30] != 0xa0 {
		return ""
	}
	if len(b) <= 42 || string(b[34:38]) != "CHLO" {
		return ""
	}
	return getGQUICCHLOSNI(b, 42, 38)
}

func getGQUICCHLOSNI(b []byte, baseOffset, tagNumOffset int) string {
	tagNum := int(binary.LittleEndian.Uint16(b[tagNumOffset : tagNumOffset+2]))
	dataOffset := baseOffset + 8*tagNum
	if len(b) <= dataOffset {
		return ""
	}
	var sniOffset uint16
	for i := range tagNum {
		offset := baseOffset + i*8
		tagName := b[offset : offset+4]
		offsetEnd := binary.LittleEndian.Uint16(b[offset+4 : offset+6])
		if bytes.Equal(tagName, []byte{'S', 'N', 'I', 0}) {
			if len(b[dataOffset:]) < int(offsetEnd) {
				return ""
			}
			return string(b[dataOffset:][sniOffset:offsetEnd])
		}
		sniOffset = offsetEnd
	}
	return ""
}

// GetVersion identifies the QUIC version of an Initial packet datagram.
func GetVersion(data []byte) uint32 {
	if len(data) < 5 {
		return VersionNotLong
	}
	if data[0] == 0x0d {
		if len(data) > 13 && string(data[9:13]) == "Q043" {
			return VersionGoogle
		}
		return VersionNone
	}
	if data[0]&0xC0 != 0xC0 {
		return VersionNotLong
	}
	version := binary.BigEndian.Uint32(data[1:5])
	switch version {
	case Version1, VersionDraft29, Version2:
		if longPacketType(data[0], version) != 0 {
			return VersionNone
		}
		return version
	}
	switch string(data[1:5]) {
	case "Q046", "Q050":
		return VersionGoogle
	}
	return VersionNone
}

// IsInitialDatagram reports whether data starts with a supported QUIC Initial packet.
func IsInitialDatagram(data []byte) bool {
	version := GetVersion(data)
	return version != VersionNone && version != VersionNotLong
}

// GetSNI extracts the SNI hostname from an IETF QUIC or gQUIC Initial datagram.
func GetSNI(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if b[0] == 0x0d {
		return getGQUIC043SNI(b)
	}
	if b[0]&0xc0 == 0xc0 {
		if len(b) > 5 {
			switch string(b[1:5]) {
			case "Q046", "Q050":
				return getGQUIC046SNI(b)
			}
		}
		return getIETFQUICSNI(b)
	}
	return ""
}

func mergeInitialCryptoFrames(plaintext []byte, stream *[]byte, covered *[]bool) error {
	for off := 0; off < len(plaintext); {
		start := off
		frameType := plaintext[start]
		end, err := frameEnd(plaintext, start)
		if err != nil {
			return err
		}
		off = end
		if frameType != quicFrameCrypto {
			continue
		}
		pos := start + 1
		offset, err := varintAt(plaintext, &pos)
		if err != nil {
			return err
		}
		length, err := varintAt(plaintext, &pos)
		if err != nil || length > uint64(end-pos) || offset+length < offset ||
			offset+length > UDPPacketSize {
			return errors.New("invalid CRYPTO frame")
		}
		streamEnd := int(offset + length)
		if streamEnd > len(*stream) {
			extended := make([]byte, streamEnd)
			copy(extended, *stream)
			*stream = extended
			extendedCoverage := make([]bool, streamEnd)
			copy(extendedCoverage, *covered)
			*covered = extendedCoverage
		}
		for index, value := range plaintext[pos : pos+int(length)] {
			target := int(offset) + index
			if (*covered)[target] && (*stream)[target] != value {
				return errors.New("conflicting CRYPTO data")
			}
			(*stream)[target] = value
			(*covered)[target] = true
		}
	}
	return nil
}

func contiguousCryptoStream(stream []byte, covered []bool) []byte {
	end := 0
	for end < len(covered) && covered[end] {
		end++
	}
	return stream[:end]
}

func splitInitialCryptoFrames(plaintext []byte) (first, second []byte, ok bool) {
	type cryptoSegment struct {
		offset uint64
		data   []byte
	}
	var segments []cryptoSegment
	var streamLength uint64
	for off := 0; off < len(plaintext); {
		start := off
		frameType := plaintext[off]
		end, err := frameEnd(plaintext, start)
		if err != nil {
			return nil, nil, false
		}
		off = end
		switch frameType {
		case quicFramePadding:
			continue
		case quicFrameCrypto:
			pos := start + 1
			offset, err := varintAt(plaintext, &pos)
			if err != nil {
				return nil, nil, false
			}
			length, err := varintAt(plaintext, &pos)
			if err != nil || length > uint64(end-pos) {
				return nil, nil, false
			}
			if offset > ^uint64(0)-length {
				return nil, nil, false
			}
			streamLength = max(streamLength, offset+length)
			segments = append(segments, cryptoSegment{
				offset: offset,
				data:   plaintext[pos : pos+int(length)],
			})
		default:
			first = append(first, plaintext[start:end]...)
		}
	}
	if len(segments) == 0 || streamLength > uint64(len(plaintext)) {
		return nil, nil, false
	}
	stream := make([]byte, int(streamLength))
	covered := make([]bool, int(streamLength))
	for _, segment := range segments {
		start := int(segment.offset)
		for i, value := range segment.data {
			index := start + i
			if covered[index] && stream[index] != value {
				return nil, nil, false
			}
			stream[index] = value
			covered[index] = true
		}
	}
	for _, present := range covered {
		if !present {
			return nil, nil, false
		}
	}
	sniStart, sniLength, found := sniHostNameRange(stream)
	if !found || sniLength <= 1 {
		return nil, nil, false
	}
	split := sniStart + sniLength/2
	if split <= 0 || split >= len(stream) {
		return nil, nil, false
	}
	first = append(first, buildCryptoFrame(0, stream[:split])...)
	second = buildCryptoFrame(uint64(split), stream[split:])
	return first, second, true
}
