package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"time"
)

var (
	v1Salt      = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	draft29Salt = []byte{0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99}
	v2Salt      = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

const (
	VersionNone    uint32 = 0
	VersionNotLong uint32 = 0xffffffff
	Version1       uint32 = 0x00000001
	VersionDraft29 uint32 = 0xff00001d
	Version2       uint32 = 0x6b3343cf
	VersionGoogle  uint32 = 0xfffffffe

	MinimumInitialDatagramSize = 1200
	UDPPacketSize              = 65535
	PendingTimeout             = 5 * time.Second
	PendingLimit               = 1024
	PendingBytes               = 256 * 1024

	quicPacketInitial byte = 0
	quicPacketRetry   byte = 3

	quicFramePadding byte = 0x00
	quicFrameACK     byte = 0x02
	quicFrameACKECN  byte = 0x03
	quicFrameCrypto  byte = 0x06

	tlsHandshakeClientHello byte = 0x01
)

func versionSalt(version uint32) []byte {
	switch version {
	case Version1:
		return v1Salt
	case VersionDraft29:
		return draft29Salt
	case Version2:
		return v2Salt
	default:
		return nil
	}
}

func hkdfExpandLabel(secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

func initialSecrets(version uint32, dcid []byte, server bool) (key, iv, hp []byte, ok bool) {
	salt := versionSalt(version)
	if salt == nil {
		return nil, nil, nil, false
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, nil, nil, false
	}
	perspective := "client in"
	if server {
		perspective = "server in"
	}
	secret, err := hkdfExpandLabel(initial, perspective, 32)
	if err != nil {
		return nil, nil, nil, false
	}
	keyLabel, ivLabel, hpLabel := "quic key", "quic iv", "quic hp"
	if version == Version2 {
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	}
	key, err = hkdfExpandLabel(secret, keyLabel, 16)
	if err != nil {
		return nil, nil, nil, false
	}
	iv, err = hkdfExpandLabel(secret, ivLabel, 12)
	if err != nil {
		return nil, nil, nil, false
	}
	hp, err = hkdfExpandLabel(secret, hpLabel, 16)
	if err != nil {
		return nil, nil, nil, false
	}
	return key, iv, hp, true
}

func clientInitialSecrets(version uint32, dcid []byte) (key, iv, hp []byte, ok bool) {
	return initialSecrets(version, dcid, false)
}

type initialCipher struct {
	aead cipher.AEAD
	hp   cipher.Block
	iv   [12]byte
}

func newInitialCipher(key, iv, hp []byte) (initialCipher, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return initialCipher{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return initialCipher{}, err
	}
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return initialCipher{}, err
	}
	var c initialCipher
	c.aead = aead
	c.hp = hpBlock
	copy(c.iv[:], iv)
	return c, nil
}

func initialCipherFor(version uint32, dcid []byte, server bool) (initialCipher, bool) {
	key, iv, hp, ok := initialSecrets(version, dcid, server)
	if !ok {
		return initialCipher{}, false
	}
	c, err := newInitialCipher(key, iv, hp)
	if err != nil {
		return initialCipher{}, false
	}
	return c, true
}

func removeHeaderProtection(packet []byte, pnOffset int, block cipher.Block) (int, error) {
	if pnOffset+20 > len(packet) {
		return 0, errors.New("short header for hp sample")
	}
	sample := packet[pnOffset+4 : pnOffset+20]
	var mask [16]byte
	block.Encrypt(mask[:], sample)
	packet[0] ^= mask[0] & 0x0f
	pnLen := int(packet[0]&0x03) + 1
	if pnOffset+pnLen > len(packet) {
		return 0, errors.New("short packet number")
	}
	for i := range pnLen {
		packet[pnOffset+i] ^= mask[1+i]
	}
	return pnLen, nil
}

func applyHeaderProtection(header []byte, pnOffset, pnLen int, block cipher.Block) error {
	if pnOffset+4+16 > len(header) {
		return errors.New("short header for hp sample")
	}
	sample := header[pnOffset+4 : pnOffset+20]
	var mask [16]byte
	block.Encrypt(mask[:], sample)
	header[0] ^= mask[0] & 0x0f
	for i := range pnLen {
		header[pnOffset+i] ^= mask[1+i]
	}
	return nil
}

func decodePacketNumber(header []byte, pnOffset, pnLen int, expected uint64) uint64 {
	var truncated uint64
	for i := range pnLen {
		truncated = truncated<<8 | uint64(header[pnOffset+i])
	}
	pnWindow := uint64(1) << (8 * pnLen)
	pnHalfWindow := pnWindow / 2
	pnMask := pnWindow - 1
	candidate := (expected & ^pnMask) | truncated
	const maxPacketNumber = uint64(1)<<62 - 1
	if candidate+pnHalfWindow <= expected && candidate <= maxPacketNumber-pnWindow {
		return candidate + pnWindow
	}
	if candidate > expected+pnHalfWindow && candidate >= pnWindow {
		return candidate - pnWindow
	}
	return candidate
}

func putPacketNumber(dst []byte, pn uint64, pnLen int) {
	for i := pnLen - 1; i >= 0; i-- {
		dst[i] = byte(pn)
		pn >>= 8
	}
}

func packetNumberLen(pn uint64) int {
	switch {
	case pn <= 0xff:
		return 1
	case pn <= 0xffff:
		return 2
	case pn <= 0xffffff:
		return 3
	default:
		return 4
	}
}

func fillNonce(out *[12]byte, iv []byte, pn uint64) {
	clear(out[:4])
	binary.BigEndian.PutUint64(out[4:], pn)
	subtle.XORBytes(out[:], out[:], iv)
}
