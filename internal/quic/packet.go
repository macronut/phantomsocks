package quic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

var (
	errNotLongHeader    = errors.New("not long header")
	errNotInitial       = errors.New("not initial")
	errShortDCID        = errors.New("short dcid")
	errShortSCIDLen     = errors.New("short scid len")
	errShortSCID        = errors.New("short scid")
	errShortToken       = errors.New("short token")
	errShortPayload     = errors.New("short payload")
	errShortCiphertext  = errors.New("short ciphertext")
	errInitialNotFound  = errors.New("Initial not found")
	errPadInitial       = errors.New("unable to pad Initial")
	errInitialTooLarge  = errors.New("rewritten Initial exceeds packet size")
	errPreserveInitSize = errors.New("unable to preserve Initial packet size")
)

type initialParse struct {
	version    uint32
	dcid       []byte
	scid       []byte
	token      []byte
	pnOffset   int
	payloadLen int
	packetLen  int
}

func longPacketType(first byte, version uint32) byte {
	packetType := (first >> 4) & 0x03
	if version == Version2 {
		switch packetType {
		case 0:
			return 3
		case 1:
			return 0
		case 2:
			return 1
		default:
			return 2
		}
	}
	return packetType
}

func parseInitialPacket(data []byte) (*initialParse, error) {
	if len(data) < 7 || data[0]&0x80 == 0 {
		return nil, errNotLongHeader
	}
	version := binary.BigEndian.Uint32(data[1:5])
	if longPacketType(data[0], version) != quicPacketInitial {
		return nil, errNotInitial
	}
	pos := 5
	dcidLen := int(data[pos])
	pos++
	if pos+dcidLen > len(data) {
		return nil, errShortDCID
	}
	dcid := data[pos : pos+dcidLen]
	pos += dcidLen
	if pos >= len(data) {
		return nil, errShortSCIDLen
	}
	scidLen := int(data[pos])
	pos++
	if pos+scidLen > len(data) {
		return nil, errShortSCID
	}
	scid := data[pos : pos+scidLen]
	pos += scidLen
	tokenLen, n, err := readVarint(data[pos:])
	if err != nil {
		return nil, err
	}
	pos += n
	if pos+int(tokenLen) > len(data) {
		return nil, errShortToken
	}
	token := data[pos : pos+int(tokenLen)]
	pos += int(tokenLen)
	payloadLen, n, err := readVarint(data[pos:])
	if err != nil {
		return nil, err
	}
	pos += n
	pnOffset := pos
	if pnOffset+int(payloadLen) > len(data) {
		return nil, errShortPayload
	}
	packetLen := pnOffset + int(payloadLen)
	return &initialParse{
		version:    version,
		dcid:       bytes.Clone(dcid),
		scid:       bytes.Clone(scid),
		token:      bytes.Clone(token),
		pnOffset:   pnOffset,
		payloadLen: int(payloadLen),
		packetLen:  packetLen,
	}, nil
}

func decryptInitialParsed(data []byte, pkt *initialParse, key, iv, hp []byte, expected uint64) (plaintext []byte, pn uint64, pnLen int, err error) {
	packet := bytes.Clone(data[:pkt.packetLen])
	pnLen, err = removeHeaderProtection(packet, pkt.pnOffset, hp)
	if err != nil {
		return nil, 0, 0, err
	}
	headerEnd := pkt.pnOffset + pnLen
	if headerEnd+pkt.payloadLen-pnLen > len(packet) {
		return nil, 0, 0, errShortCiphertext
	}
	pn = decodePacketNumber(packet, pkt.pnOffset, pnLen, expected)
	aad := packet[:headerEnd]
	ciphertext := packet[headerEnd : pkt.pnOffset+pkt.payloadLen]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, 0, 0, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, 0, err
	}
	plaintext, err = aead.Open(nil, nonce(iv, pn), ciphertext, aad)
	if err != nil {
		return nil, 0, 0, err
	}
	return plaintext, pn, pnLen, nil
}

func decryptInitialWithExpected(data, key, iv, hp []byte, expected uint64) (plaintext []byte, pn uint64, pnLen int, err error) {
	pkt, err := parseInitialPacket(data)
	if err != nil {
		return nil, 0, 0, err
	}
	return decryptInitialParsed(data, pkt, key, iv, hp, expected)
}

func decryptInitial(data, key, iv, hp []byte) (plaintext []byte, pn uint64, err error) {
	plaintext, pn, _, err = decryptInitialWithExpected(data, key, iv, hp, 0)
	return plaintext, pn, err
}

func encryptInitialWithPNLen(version uint32, dcid, scid, token []byte, pn uint64, pnLen int, plaintext, key, iv, hp []byte) ([]byte, error) {
	if pnLen < 1 || pnLen > 4 {
		pnLen = packetNumberLen(pn)
	}
	pnBytes := encodePacketNumber(pn, pnLen)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	var header []byte
	first := byte(0xc0 | byte(pnLen-1))
	if version == Version2 {
		first |= 0x10
	}
	header = append(header, first)
	header = binary.BigEndian.AppendUint32(header, version)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = append(header, writeVarint(uint64(len(token)))...)
	header = append(header, token...)
	header = append(header, writeVarint(uint64(pnLen+len(plaintext)+16))...)
	pnOffset := len(header)
	header = append(header, pnBytes...)

	ciphertext := aead.Seal(nil, nonce(iv, pn), plaintext, header)
	buf := append(header, ciphertext...)
	if err := applyHeaderProtection(buf, pnOffset, pnLen, hp); err != nil {
		return nil, err
	}
	return buf, nil
}

func encryptInitial(version uint32, dcid, scid, token []byte, pn uint64, plaintext, key, iv, hp []byte) ([]byte, error) {
	return encryptInitialWithPNLen(version, dcid, scid, token, pn, packetNumberLen(pn), plaintext, key, iv, hp)
}

func longPacketEnd(data []byte) (packetType byte, end int, err error) {
	if len(data) < 7 || data[0]&0x80 == 0 {
		return 0, 0, errNotLongHeader
	}
	version := binary.BigEndian.Uint32(data[1:5])
	pos := 5
	dcidLen := int(data[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen >= len(data) {
		return 0, 0, errShortDCID
	}
	pos += dcidLen
	scidLen := int(data[pos])
	pos++
	if scidLen > 20 || pos+scidLen > len(data) {
		return 0, 0, errShortSCID
	}
	pos += scidLen
	if version == 0 {
		return 0xff, len(data), nil
	}
	packetType = longPacketType(data[0], version)
	if packetType == quicPacketRetry {
		return packetType, len(data), nil
	}
	if packetType == quicPacketInitial {
		tokenLen, n, err := readVarint(data[pos:])
		if err != nil {
			return 0, 0, err
		}
		pos += n
		if tokenLen > uint64(len(data)-pos) {
			return 0, 0, errShortToken
		}
		pos += int(tokenLen)
	}
	payloadLen, n, err := readVarint(data[pos:])
	if err != nil {
		return 0, 0, err
	}
	pos += n
	if payloadLen > uint64(len(data)-pos) {
		return 0, 0, errShortPayload
	}
	return packetType, pos + int(payloadLen), nil
}

func locateInitial(data []byte) (prefix, packet, suffix []byte, retry bool, err error) {
	for off := 0; off < len(data); {
		if data[off]&0x80 == 0 {
			return nil, nil, nil, false, errInitialNotFound
		}
		packetType, end, err := longPacketEnd(data[off:])
		if err != nil {
			return nil, nil, nil, false, err
		}
		end += off
		if packetType == quicPacketRetry {
			return nil, nil, nil, true, nil
		}
		if packetType == quicPacketInitial {
			return data[:off], data[off:end], data[end:], false, nil
		}
		off = end
	}
	return nil, nil, nil, false, errInitialNotFound
}

func varintEncodedLen(v uint64) int {
	switch {
	case v <= 63:
		return 1
	case v <= 16383:
		return 2
	case v <= 1073741823:
		return 4
	default:
		return 8
	}
}

func initialPacketSize(pkt *initialParse, pnLen, plainLen int) int {
	payloadLen := pnLen + plainLen + 16
	headerPrefix := 7 + len(pkt.dcid) + len(pkt.scid) + varintEncodedLen(uint64(len(pkt.token))) + len(pkt.token)
	return headerPrefix + varintEncodedLen(uint64(payloadLen)) + payloadLen
}

func encryptPaddedInitial(pkt *initialParse, pn uint64, pnLen int, plaintext, key, iv, hp []byte, otherDatagramBytes int) ([]byte, error) {
	if pnLen < 1 || pnLen > 4 {
		pnLen = packetNumberLen(pn)
	}
	padding := 0
	for range 3 {
		size := initialPacketSize(pkt, pnLen, len(plaintext)+padding)
		missing := MinimumInitialDatagramSize - otherDatagramBytes - size
		if missing <= 0 {
			break
		}
		padding += missing
	}
	if initialPacketSize(pkt, pnLen, len(plaintext)+padding)+otherDatagramBytes < MinimumInitialDatagramSize {
		return nil, errPadInitial
	}
	buf := plaintext
	if padding > 0 {
		buf = make([]byte, len(plaintext)+padding)
		copy(buf, plaintext)
	}
	return encryptInitialWithPNLen(
		pkt.version, pkt.dcid, pkt.scid, pkt.token, pn, pnLen, buf, key, iv, hp,
	)
}

func encryptInitialToPacketSize(pkt *initialParse, pn uint64, pnLen int, plaintext, key, iv, hp []byte, targetSize int) ([]byte, error) {
	if pnLen < 1 || pnLen > 4 {
		pnLen = packetNumberLen(pn)
	}
	padding := 0
	matched := false
	for range 8 {
		size := initialPacketSize(pkt, pnLen, len(plaintext)+padding)
		if size == targetSize {
			matched = true
			break
		}
		adjustment := targetSize - size
		if padding+adjustment < 0 {
			return nil, errInitialTooLarge
		}
		padding += adjustment
	}
	if !matched {
		return nil, errPreserveInitSize
	}
	buf := plaintext
	if padding > 0 {
		buf = make([]byte, len(plaintext)+padding)
		copy(buf, plaintext)
	}
	return encryptInitialWithPNLen(
		pkt.version, pkt.dcid, pkt.scid, pkt.token, pn, pnLen, buf, key, iv, hp,
	)
}
