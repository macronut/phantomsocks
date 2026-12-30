package quic

import (
	"bytes"
	"errors"
	"net"
	"slices"
	"sync"

	"github.com/macronut/phantomsocks/internal/netutil"
)

const bogusCryptoOffset uint64 = 8192

var (
	bogusCryptoPayload = []byte{0x00, 0x00, 0x00, 0x00}
	prefixACKFrame     = []byte{0x02, 0x00, 0x00, 0x00, 0x00}
)

// WriteOptions configures QUIC Initial packet rewriting, fake-TTL injection, and packet ordering.
type WriteOptions struct {
	FakeTTL     int
	RestoreTTL  int
	Randomize   bool
	Reverse     bool
	BogusCrypto bool
	PrefixACK   bool
}

// InitialRewriter splits client QUIC Initial packets around SNI and remaps server ACKs.
type InitialRewriter struct {
	mu sync.Mutex

	initialized    bool
	version        uint32
	clientDCID     []byte
	firstClientPN  uint64
	clientExpected uint64
	serverExpected uint64

	// Cached Initial ciphers for (version, clientDCID).
	clientCipher initialCipher
	serverCipher initialCipher
}

func (r *InitialRewriter) initialPN() uint64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.initialized {
		return 0
	}
	return r.firstClientPN
}

func (r *InitialRewriter) resetLocked() {
	r.initialized = false
	r.version = 0
	r.clientDCID = nil
	r.firstClientPN = 0
	r.clientExpected = 0
	r.serverExpected = 0
	r.clientCipher = initialCipher{}
	r.serverCipher = initialCipher{}
}

func (r *InitialRewriter) clientCipherLocked(version uint32, dcid []byte) (initialCipher, bool) {
	if r.initialized && version == r.version && bytes.Equal(dcid, r.clientDCID) && r.clientCipher.aead != nil {
		return r.clientCipher, true
	}
	return initialCipherFor(version, dcid, false)
}

func (r *InitialRewriter) serverCipherLocked(version uint32) (initialCipher, bool) {
	if r.serverCipher.aead != nil && version == r.version {
		return r.serverCipher, true
	}
	c, ok := initialCipherFor(version, r.clientDCID, true)
	if ok {
		r.serverCipher = c
	}
	return c, ok
}

func joinDatagram(parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func fragmentClientInitial(prefix, packet, suffix []byte, pkt *initialParse, plaintext []byte, pn uint64, pnLen int, c initialCipher) ([][]byte, error) {
	firstPlain, secondPlain, ok := splitInitialCryptoFrames(plaintext)
	if !ok {
		return nil, errors.New("CRYPTO frame cannot be split")
	}
	firstPacket, err := encryptPaddedInitial(pkt, pn, pnLen, firstPlain, c, len(prefix))
	if err != nil {
		return nil, err
	}
	secondPNLen := max(pnLen, packetNumberLen(pn+1))
	secondPacket, err := encryptPaddedInitial(pkt, pn+1, secondPNLen, secondPlain, c, len(suffix))
	if err != nil {
		return nil, err
	}
	return [][]byte{
		joinDatagram(prefix, firstPacket),
		joinDatagram(secondPacket, suffix),
	}, nil
}

// RewriteClient splits the first client Initial packet and shifts subsequent Initial packet numbers.
func (r *InitialRewriter) RewriteClient(data []byte) [][]byte {
	if r == nil || len(data) == 0 || data[0]&0x80 == 0 {
		return [][]byte{data}
	}

	prefix, packet, suffix, _, err := locateInitial(data)
	if err != nil {
		return [][]byte{data}
	}
	pkt, err := parseInitialPacket(packet)
	if err != nil {
		return [][]byte{data}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	c, ok := r.clientCipherLocked(pkt.version, pkt.dcid)
	if !ok {
		return [][]byte{data}
	}
	expected := uint64(0)
	if r.initialized {
		expected = r.clientExpected
	}
	plaintext, pn, pnLen, err := decryptInitialParsed(packet, pkt, c, expected)
	if err != nil {
		return [][]byte{data}
	}

	if !r.initialized {
		datagrams, splitErr := fragmentClientInitial(prefix, packet, suffix, pkt, plaintext, pn, pnLen, c)
		if splitErr != nil {
			return [][]byte{data}
		}
		r.initialized = true
		r.version = pkt.version
		r.clientDCID = bytes.Clone(pkt.dcid)
		r.clientCipher = c
		r.firstClientPN = pn
		r.clientExpected = pn + 1
		r.serverExpected = 0
		return datagrams
	}

	if pkt.version != r.version || !bytes.Equal(pkt.dcid, r.clientDCID) {
		return [][]byte{data}
	}
	if pn == r.firstClientPN {
		datagrams, splitErr := fragmentClientInitial(prefix, packet, suffix, pkt, plaintext, pn, pnLen, c)
		if splitErr == nil {
			return datagrams
		}
		return [][]byte{data}
	}
	if pn <= r.firstClientPN {
		return [][]byte{data}
	}

	rewrittenPN := pn + 1
	pnLen = max(pnLen, packetNumberLen(rewrittenPN))
	rewrittenPacket, err := encryptPaddedInitial(pkt, rewrittenPN, pnLen, plaintext, c, len(prefix)+len(suffix))
	if err != nil {
		return [][]byte{data}
	}
	if pn >= r.clientExpected {
		r.clientExpected = pn + 1
	}
	return [][]byte{joinDatagram(prefix, rewrittenPacket, suffix)}
}

// RewriteServer remaps ACK ranges in server Initial packets back to the client's packet numbering.
func (r *InitialRewriter) RewriteServer(data []byte) []byte {
	if r == nil || len(data) == 0 || data[0]&0x80 == 0 {
		return data
	}

	prefix, packet, suffix, retry, err := locateInitial(data)
	if !retry && err != nil {
		return data
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if retry {
		r.resetLocked()
		return data
	}
	if !r.initialized {
		return data
	}
	pkt, err := parseInitialPacket(packet)
	if err != nil || pkt.version != r.version {
		return data
	}
	c, ok := r.serverCipherLocked(pkt.version)
	if !ok {
		return data
	}
	plaintext, pn, pnLen, err := decryptInitialParsed(packet, pkt, c, r.serverExpected)
	if err != nil {
		return data
	}
	rewrittenPlaintext, err := rewriteAckFrames(plaintext, r.firstClientPN)
	if err != nil {
		return data
	}
	if pn >= r.serverExpected {
		r.serverExpected = pn + 1
	}
	if bytes.Equal(plaintext, rewrittenPlaintext) {
		return data
	}
	targetPacketSize := pkt.packetLen
	if len(data) < MinimumInitialDatagramSize {
		targetPacketSize += MinimumInitialDatagramSize - len(data)
	}
	rewrittenPacket, err := encryptInitialToPacketSize(
		pkt, pn, pnLen, rewrittenPlaintext, c, targetPacketSize,
	)
	if err != nil {
		return data
	}
	return joinDatagram(prefix, rewrittenPacket, suffix)
}

type fakeInitialPacket struct {
	datagramIndex int
	off           int
	end           int
	pkt           *initialParse
	pn            uint64
	pnLen         int
	plaintext     []byte
	cipher        initialCipher
}

func replaceInitialCryptoFrames(plaintext, stream []byte) ([]byte, error) {
	out := bytes.Clone(plaintext)
	for off := 0; off < len(out); {
		start := off
		frameType := out[start]
		end, err := frameEnd(out, start)
		if err != nil {
			return nil, err
		}
		off = end
		if frameType != quicFrameCrypto {
			continue
		}
		pos := start + 1
		offset, err := varintAt(out, &pos)
		if err != nil {
			return nil, err
		}
		length, err := varintAt(out, &pos)
		if err != nil || length > uint64(end-pos) || offset > uint64(len(stream)) || length > uint64(len(stream))-offset {
			return nil, errors.New("invalid CRYPTO frame")
		}
		copy(out[pos:pos+int(length)], stream[int(offset):int(offset+length)])
	}
	return out, nil
}

func buildFakeInitialDatagrams(datagrams [][]byte, randomize bool, expectedPN uint64) [][]byte {
	if len(datagrams) == 0 {
		return nil
	}
	var (
		version      uint32
		dcid         []byte
		cachedCipher initialCipher
		hasCipher    bool
		expected     = expectedPN
		stream       []byte
		covered      []bool
		packets      []fakeInitialPacket
	)
	for i, data := range datagrams {
		for off := 0; off < len(data); {
			if data[off]&0x80 == 0 {
				break
			}
			packetType, packetEnd, err := longPacketEnd(data[off:])
			if err != nil {
				break
			}
			if packetType == quicPacketRetry {
				return nil
			}
			if packetType == quicPacketInitial {
				rawPacket := data[off : off+packetEnd]
				pkt, err := parseInitialPacket(rawPacket)
				if err != nil {
					return nil
				}
				if version != 0 && (pkt.version != version || !bytes.Equal(pkt.dcid, dcid)) {
					return nil
				}
				if !hasCipher {
					var ok bool
					cachedCipher, ok = initialCipherFor(pkt.version, pkt.dcid, false)
					if !ok {
						return nil
					}
					hasCipher = true
				}
				c := cachedCipher
				plain, pn, pnLen, err := decryptInitialParsed(rawPacket, pkt, c, expected)
				if err != nil {
					return nil
				}
				if version == 0 {
					version = pkt.version
					dcid = bytes.Clone(pkt.dcid)
				}
				if pn >= expected {
					expected = pn + 1
				}
				if err := mergeInitialCryptoFrames(plain, &stream, &covered); err != nil {
					return nil
				}
				packets = append(packets, fakeInitialPacket{
					datagramIndex: i,
					off:           off,
					end:           off + packetEnd,
					pkt:           pkt,
					pn:            pn,
					pnLen:         pnLen,
					plaintext:     plain,
					cipher:        c,
				})
			}
			off += packetEnd
		}
	}
	if len(packets) == 0 {
		return nil
	}
	contiguous := contiguousCryptoStream(stream, covered)
	sniStart, sniLength, ok := sniHostNameRange(contiguous)
	if !ok || sniLength == 0 {
		return nil
	}
	fakeContiguous, _ := netutil.FakePayload(contiguous, sniStart, sniLength, randomize)
	fakeStream := bytes.Clone(stream)
	copy(fakeStream, fakeContiguous)

	fakeDatagrams := make([][]byte, len(datagrams))
	for i, data := range datagrams {
		fakeDatagrams[i] = bytes.Clone(data)
	}
	for _, item := range packets {
		fakePlain, err := replaceInitialCryptoFrames(item.plaintext, fakeStream)
		if err != nil {
			return nil
		}
		fakePacket, err := encryptInitialToPacketSize(
			item.pkt, item.pn, item.pnLen, fakePlain, item.cipher, item.pkt.packetLen,
		)
		if err != nil {
			return nil
		}
		copy(fakeDatagrams[item.datagramIndex][item.off:item.end], fakePacket)
	}
	return fakeDatagrams
}

func decorateInitialPlaintext(plaintext []byte, opts WriteOptions) ([]byte, bool) {
	if !opts.BogusCrypto && !opts.PrefixACK {
		return plaintext, false
	}

	var (
		kept         []byte
		hasCrypto    bool
		hasAck       bool
		maxCryptoEnd uint64
	)
	for off := 0; off < len(plaintext); {
		start := off
		frameType := plaintext[start]
		end, err := frameEnd(plaintext, start)
		if err != nil {
			return plaintext, false
		}
		off = end
		switch frameType {
		case quicFramePadding:
			continue
		case quicFrameACK, quicFrameACKECN:
			hasAck = true
		case quicFrameCrypto:
			hasCrypto = true
			pos := start + 1
			offset, err := varintAt(plaintext, &pos)
			if err != nil {
				return plaintext, false
			}
			length, err := varintAt(plaintext, &pos)
			if err != nil || length > uint64(end-pos) || offset > ^uint64(0)-length {
				return plaintext, false
			}
			maxCryptoEnd = max(maxCryptoEnd, offset+length)
		}
		kept = append(kept, plaintext[start:end]...)
	}
	if !hasCrypto {
		return plaintext, false
	}

	var prefix []byte
	if opts.PrefixACK && !hasAck {
		prefix = append(prefix, prefixACKFrame...)
	}
	if opts.BogusCrypto {
		offset := bogusCryptoOffset
		if maxCryptoEnd >= offset {
			offset = maxCryptoEnd + 1024
		}
		if offset <= UDPPacketSize-uint64(len(bogusCryptoPayload)) {
			prefix = append(prefix, buildCryptoFrame(offset, bogusCryptoPayload)...)
		}
	}
	if len(prefix) == 0 {
		return plaintext, false
	}

	return slices.Concat(prefix, kept), true
}

func decorateInitialDatagrams(datagrams [][]byte, opts WriteOptions, expectedPN uint64) [][]byte {
	if (!opts.BogusCrypto && !opts.PrefixACK) || len(datagrams) == 0 {
		return datagrams
	}

	expected := expectedPN
	out := make([][]byte, len(datagrams))
	for i, data := range datagrams {
		out[i] = data
		prefix, packet, suffix, retry, err := locateInitial(data)
		if err != nil || retry {
			continue
		}
		pkt, err := parseInitialPacket(packet)
		if err != nil {
			continue
		}
		c, ok := initialCipherFor(pkt.version, pkt.dcid, false)
		if !ok {
			continue
		}
		plain, pn, pnLen, err := decryptInitialParsed(packet, pkt, c, expected)
		if err != nil {
			continue
		}
		if pn >= expected {
			expected = pn + 1
		}
		decorated, changed := decorateInitialPlaintext(plain, opts)
		if !changed {
			continue
		}
		rewrittenPacket, err := encryptPaddedInitial(pkt, pn, pnLen, decorated, c, len(prefix)+len(suffix))
		if err != nil {
			continue
		}
		out[i] = joinDatagram(prefix, rewrittenPacket, suffix)
	}
	return out
}

func writeInitialPipeline(
	datagrams [][]byte,
	opts WriteOptions,
	rewriter *InitialRewriter,
	canFake bool,
	writeFakes func([][]byte) error,
	writeOne func([]byte) error,
) error {
	if len(datagrams) == 0 {
		return nil
	}
	realDatagrams := make([][]byte, 0, len(datagrams)+1)
	for _, data := range datagrams {
		realDatagrams = append(realDatagrams, rewriter.RewriteClient(data)...)
	}
	needDecorate := opts.BogusCrypto || opts.PrefixACK
	needFake := opts.FakeTTL > 0 && canFake
	if needDecorate || needFake {
		expectedPN := rewriter.initialPN()
		if needDecorate {
			realDatagrams = decorateInitialDatagrams(realDatagrams, opts, expectedPN)
		}
		if needFake {
			if fakeDatagrams := buildFakeInitialDatagrams(realDatagrams, opts.Randomize, expectedPN); len(fakeDatagrams) > 0 {
				if err := writeFakes(fakeDatagrams); err != nil {
					return err
				}
			}
		}
	}
	if opts.Reverse {
		for _, datagram := range slices.Backward(realDatagrams) {
			if err := writeOne(datagram); err != nil {
				return err
			}
		}
		return nil
	}
	for _, datagram := range realDatagrams {
		if err := writeOne(datagram); err != nil {
			return err
		}
	}
	return nil
}

// WriteInitialDatagrams rewrites, optionally injects low-TTL fakes, and writes QUIC Initial datagrams to conn.
func WriteInitialDatagrams(conn net.Conn, datagrams [][]byte, opts WriteOptions, rewriter *InitialRewriter) error {
	return writeInitialPipeline(
		datagrams,
		opts,
		rewriter,
		netutil.CanWriteUDPWithTTL(conn),
		func(fakes [][]byte) error {
			return netutil.WriteUDPDatagramsWithTTL(conn, fakes, opts.FakeTTL, opts.RestoreTTL)
		},
		func(datagram []byte) error {
			_, err := conn.Write(datagram)
			return err
		},
	)
}

// WriteDatagram writes a single QUIC datagram through rewriter and opts.
func WriteDatagram(conn net.Conn, data []byte, opts WriteOptions, rewriter *InitialRewriter) error {
	if len(data) == 0 || data[0]&0x80 == 0 {
		_, err := conn.Write(data)
		return err
	}
	return WriteInitialDatagrams(conn, [][]byte{data}, opts, rewriter)
}
