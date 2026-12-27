package quic

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
)

// BuildDecoyInitial builds a valid QUIC v1 Initial datagram padded to at least
// MinimumInitialDatagramSize bytes with randomized DCID/SCID and a valid
// TLS 1.3 ClientHello. Domain names are placed in the SNI extension; empty
// values and IP literals omit SNI per RFC 6066.
func BuildDecoyInitial(sni string) ([]byte, error) {
	if net.ParseIP(sni) != nil {
		sni = ""
	}

	dcid := make([]byte, 8)
	scid := make([]byte, 8)
	if _, err := rand.Read(dcid); err != nil {
		return nil, err
	}
	if _, err := rand.Read(scid); err != nil {
		return nil, err
	}
	key, iv, hp, ok := clientInitialSecrets(Version1, dcid)
	if !ok {
		return nil, errors.New("failed to derive QUIC v1 initial secrets")
	}

	clientHello, err := buildTLS13ClientHello(sni, scid)
	if err != nil {
		return nil, err
	}
	cryptoFrame := buildCryptoFrame(0, clientHello)

	// Header overhead: 1(first) + 4(ver) + 1(dcidLen) + 8(dcid) + 1(scidLen) +
	// 8(scid) + 1(tokenLen=0) + 2(length varint) + 1(pnLen=1) + 16(GCM tag) = 43.
	const overhead = 43
	plaintextLen := max(MinimumInitialDatagramSize-overhead, len(cryptoFrame))
	plaintext := make([]byte, plaintextLen)
	copy(plaintext, cryptoFrame)

	pkt, err := encryptInitial(Version1, dcid, scid, nil, 0, plaintext, key, iv, hp)
	if err != nil {
		return nil, err
	}
	if len(pkt) < MinimumInitialDatagramSize {
		padded := make([]byte, MinimumInitialDatagramSize)
		copy(padded, pkt)
		return padded, nil
	}
	return pkt, nil
}

func appendTLSExt(dst []byte, extType uint16, body []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, extType)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(body)))
	return append(dst, body...)
}

func appendQUICTransportParam(dst []byte, id uint64, val []byte) []byte {
	dst = AppendVarint(dst, id)
	dst = AppendVarint(dst, uint64(len(val)))
	return append(dst, val...)
}

func buildTLS13ClientHello(sni string, scid []byte) ([]byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()

	var exts []byte

	// server_name (0x0000); omitted for IP literals per RFC 6066
	if sni != "" {
		sniList := make([]byte, 0, 1+2+len(sni))
		sniList = append(sniList, 0x00) // host_name
		sniList = binary.BigEndian.AppendUint16(sniList, uint16(len(sni)))
		sniList = append(sniList, sni...)
		sniBody := make([]byte, 0, 2+len(sniList))
		sniBody = binary.BigEndian.AppendUint16(sniBody, uint16(len(sniList)))
		sniBody = append(sniBody, sniList...)
		exts = appendTLSExt(exts, 0x0000, sniBody)
	}

	// supported_groups (0x000a): x25519, secp256r1
	exts = appendTLSExt(exts, 0x000a, []byte{0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})

	// signature_algorithms (0x000d): ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, ed25519
	exts = appendTLSExt(exts, 0x000d, []byte{0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07})

	// application_layer_protocol_negotiation (0x0010): "h3"
	exts = appendTLSExt(exts, 0x0010, []byte{0x00, 0x03, 0x02, 'h', '3'})

	// supported_versions (0x002b): TLS 1.3 (0x0304)
	exts = appendTLSExt(exts, 0x002b, []byte{0x02, 0x03, 0x04})

	// key_share (0x0033): X25519
	ksEntry := make([]byte, 0, 4+len(pub))
	ksEntry = binary.BigEndian.AppendUint16(ksEntry, 0x001d)
	ksEntry = binary.BigEndian.AppendUint16(ksEntry, uint16(len(pub)))
	ksEntry = append(ksEntry, pub...)
	ksBody := make([]byte, 0, 2+len(ksEntry))
	ksBody = binary.BigEndian.AppendUint16(ksBody, uint16(len(ksEntry)))
	ksBody = append(ksBody, ksEntry...)
	exts = appendTLSExt(exts, 0x0033, ksBody)

	// quic_transport_parameters (0x0039)
	var tp []byte
	tp = appendQUICTransportParam(tp, 0x01, AppendVarint(nil, 30000))   // max_idle_timeout
	tp = appendQUICTransportParam(tp, 0x04, AppendVarint(nil, 1048576)) // initial_max_data
	tp = appendQUICTransportParam(tp, 0x05, AppendVarint(nil, 262144))  // initial_max_stream_data_bidi_local
	tp = appendQUICTransportParam(tp, 0x08, AppendVarint(nil, 100))     // initial_max_streams_bidi
	tp = appendQUICTransportParam(tp, 0x0f, scid)                 // initial_source_connection_id
	exts = appendTLSExt(exts, 0x0039, tp)

	var body []byte
	body = binary.BigEndian.AppendUint16(body, 0x0303) // legacy_version = TLS 1.2
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	body = append(body, random...)
	body = append(body, 0x00) // legacy_session_id len = 0
	// cipher_suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	body = append(body, 0x01, 0x00) // legacy_compression_methods = null
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 4+len(body))
	msg[0] = tlsHandshakeClientHello
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg, nil
}
