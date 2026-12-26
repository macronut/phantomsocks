package quic

import (
	"bytes"
	"cmp"
	"errors"
	"slices"
	"time"
)

// Collector reassembles CRYPTO stream bytes across QUIC Initial packets.
type Collector struct {
	version  uint32
	dcid     []byte
	expected uint64
	stream   []byte
	covered  []bool

	key, iv, hp []byte
}

func (c *Collector) reset() {
	c.version = 0
	c.dcid = nil
	c.expected = 0
	c.stream = nil
	c.covered = nil
	c.key, c.iv, c.hp = nil, nil, nil
}

// Add decrypts Initial packets in data, merges CRYPTO frames, and returns SNI once ClientHello is complete.
func (c *Collector) Add(data []byte) (sni string, lowestPN uint64, err error) {
	lowestPN = ^uint64(0)
	foundInitial := false
	for off := 0; off < len(data); {
		if data[off]&0x80 == 0 {
			break
		}
		packetType, packetEnd, err := longPacketEnd(data[off:])
		if err != nil {
			return "", 0, err
		}
		if packetType == quicPacketRetry {
			c.reset()
			return "", 0, errors.New("QUIC Retry")
		}
		if packetType == quicPacketInitial {
			foundInitial = true
			packet := data[off : off+packetEnd]
			pkt, err := parseInitialPacket(packet)
			if err != nil {
				return "", 0, err
			}
			if c.version != 0 &&
				(pkt.version != c.version || !bytes.Equal(pkt.dcid, c.dcid)) {
				c.reset()
			}
			var (
				key, iv, hp []byte
				ok          bool
			)
			if c.version != 0 && len(c.key) > 0 {
				key, iv, hp, ok = c.key, c.iv, c.hp, true
			} else {
				key, iv, hp, ok = clientInitialSecrets(pkt.version, pkt.dcid)
			}
			if !ok {
				return "", 0, errors.New("unsupported QUIC version")
			}
			plain, pn, _, err := decryptInitialParsed(packet, pkt, key, iv, hp, c.expected)
			if err != nil {
				return "", 0, err
			}
			if c.version == 0 {
				c.version = pkt.version
				c.dcid = bytes.Clone(pkt.dcid)
				c.key, c.iv, c.hp = key, iv, hp
			}
			lowestPN = min(lowestPN, pn)
			if pn >= c.expected {
				c.expected = pn + 1
			}
			if err := mergeInitialCryptoFrames(plain, &c.stream, &c.covered); err != nil {
				return "", 0, err
			}
		}
		off += packetEnd
	}
	if !foundInitial {
		return "", 0, errors.New("QUIC Initial not found")
	}
	stream := contiguousCryptoStream(c.stream, c.covered)
	if start, length, ok := sniHostNameRange(stream); ok && clientHelloComplete(stream) {
		return string(stream[start : start+length]), lowestPN, nil
	}
	return "", lowestPN, nil
}

type pendingPacket struct {
	pn   uint64
	data []byte
}

// Pending buffers Initial datagrams until a complete TLS ClientHello arrives.
type Pending struct {
	collector Collector
	packets   []pendingPacket
	size      int
	updated   time.Time
}

// Expired reports whether the pending queue has timed out relative to now.
func (p *Pending) Expired(now time.Time) bool {
	if p.updated.IsZero() {
		return false
	}
	return now.Sub(p.updated) > PendingTimeout
}

// Add appends a datagram to the pending queue and returns the extracted SNI if ready.
func (p *Pending) Add(data []byte, now time.Time) (sni string, err error) {
	sni, pn, err := p.collector.Add(data)
	if err != nil {
		return "", err
	}
	p.packets = append(p.packets, pendingPacket{
		pn:   pn,
		data: bytes.Clone(data),
	})
	p.size += len(data)
	p.updated = now
	return sni, nil
}

// OverLimit reports whether buffered bytes exceed PendingBytes.
func (p *Pending) OverLimit() bool {
	return p.size > PendingBytes
}

// Datagrams returns buffered datagrams sorted by packet number.
func (p *Pending) Datagrams() [][]byte {
	packets := slices.Clone(p.packets)
	slices.SortStableFunc(packets, func(a, b pendingPacket) int {
		return cmp.Compare(a.pn, b.pn)
	})
	datagrams := make([][]byte, 0, len(packets))
	for _, packet := range packets {
		datagrams = append(datagrams, packet.data)
	}
	return datagrams
}

// Stats returns the packet count and contiguous CRYPTO byte count collected so far.
func (p *Pending) Stats() (packetCount, contiguous int) {
	stream := contiguousCryptoStream(p.collector.stream, p.collector.covered)
	return len(p.packets), len(stream)
}

// ClientHelloReady reports whether a complete TLS ClientHello has been collected.
func (p *Pending) ClientHelloReady() bool {
	stream := contiguousCryptoStream(p.collector.stream, p.collector.covered)
	return clientHelloComplete(stream)
}

// Accumulate buffers Initial packets until the ClientHello is complete.
// A non-Initial packet flushes the queue followed by a copy of the borrowed payload.
func (p *Pending) Accumulate(data []byte, now time.Time) (datagrams [][]byte, waiting bool, err error) {
	if !IsInitialDatagram(data) {
		return append(p.Datagrams(), bytes.Clone(data)), false, nil
	}
	if _, err = p.Add(data, now); err != nil {
		return nil, false, err
	}
	if p.OverLimit() {
		return nil, false, errors.New("QUIC Initial pending data limit reached")
	}
	if !p.ClientHelloReady() {
		return nil, true, nil
	}
	return p.Datagrams(), false, nil
}
