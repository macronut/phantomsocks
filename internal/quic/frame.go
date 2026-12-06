package quic

import "errors"

func buildCryptoFrame(offset uint64, data []byte) []byte {
	frame := []byte{0x06}
	frame = append(frame, writeVarint(offset)...)
	frame = append(frame, writeVarint(uint64(len(data)))...)
	return append(frame, data...)
}

type ackRange struct {
	smallest uint64
	largest  uint64
}

type ackFrame struct {
	frameType byte
	delay     uint64
	ranges    []ackRange
	ecn       [3]uint64
}

func varintAt(data []byte, off *int) (uint64, error) {
	if *off >= len(data) {
		return 0, errors.New("short varint")
	}
	value, n, err := readVarint(data[*off:])
	if err != nil {
		return 0, err
	}
	*off += n
	return value, nil
}

func parseAckFrame(data []byte, off int, frameType byte) (ackFrame, int, error) {
	var ack ackFrame
	ack.frameType = frameType

	largest, err := varintAt(data, &off)
	if err != nil {
		return ack, off, err
	}
	ack.delay, err = varintAt(data, &off)
	if err != nil {
		return ack, off, err
	}
	rangeCount, err := varintAt(data, &off)
	if err != nil {
		return ack, off, err
	}
	if rangeCount > uint64(len(data)-off) {
		return ack, off, errors.New("invalid ACK range count")
	}
	firstRange, err := varintAt(data, &off)
	if err != nil || firstRange > largest {
		return ack, off, errors.New("invalid ACK first range")
	}
	ack.ranges = append(ack.ranges, ackRange{smallest: largest - firstRange, largest: largest})
	for range rangeCount {
		gap, err := varintAt(data, &off)
		if err != nil {
			return ack, off, err
		}
		span, err := varintAt(data, &off)
		if err != nil {
			return ack, off, err
		}
		previous := ack.ranges[len(ack.ranges)-1].smallest
		if gap > previous || previous-gap < 2 {
			return ack, off, errors.New("invalid ACK gap")
		}
		nextLargest := previous - gap - 2
		if span > nextLargest {
			return ack, off, errors.New("invalid ACK range")
		}
		ack.ranges = append(ack.ranges, ackRange{
			smallest: nextLargest - span,
			largest:  nextLargest,
		})
	}
	if frameType == 0x03 {
		for i := range ack.ecn {
			ack.ecn[i], err = varintAt(data, &off)
			if err != nil {
				return ack, off, err
			}
		}
	}
	return ack, off, nil
}

func appendAckFrame(dst []byte, ack ackFrame) ([]byte, error) {
	if len(ack.ranges) == 0 {
		return nil, errors.New("ACK has no ranges")
	}
	for _, r := range ack.ranges {
		if r.smallest > r.largest {
			return nil, errors.New("invalid ACK range")
		}
	}
	dst = append(dst, ack.frameType)
	dst = append(dst, writeVarint(ack.ranges[0].largest)...)
	dst = append(dst, writeVarint(ack.delay)...)
	dst = append(dst, writeVarint(uint64(len(ack.ranges)-1))...)
	dst = append(dst, writeVarint(ack.ranges[0].largest-ack.ranges[0].smallest)...)
	for i := 1; i < len(ack.ranges); i++ {
		previous := ack.ranges[i-1]
		current := ack.ranges[i]
		if current.largest+2 > previous.smallest {
			return nil, errors.New("overlapping ACK ranges")
		}
		dst = append(dst, writeVarint(previous.smallest-current.largest-2)...)
		dst = append(dst, writeVarint(current.largest-current.smallest)...)
	}
	if ack.frameType == 0x03 {
		for _, count := range ack.ecn {
			dst = append(dst, writeVarint(count)...)
		}
	}
	return dst, nil
}

func mapAckPN(pn, first uint64) uint64 {
	switch {
	case pn == first || pn == first+1:
		return first
	case pn > first+1:
		return pn - 1
	default:
		return pn
	}
}

func remapAck(ack ackFrame, first uint64) ackFrame {
	mapped := make([]ackRange, 0, len(ack.ranges))
	for _, r := range ack.ranges {
		current := ackRange{
			smallest: mapAckPN(r.smallest, first),
			largest:  mapAckPN(r.largest, first),
		}
		if len(mapped) > 0 && current.largest+1 >= mapped[len(mapped)-1].smallest {
			mapped[len(mapped)-1].smallest = min(mapped[len(mapped)-1].smallest, current.smallest)
			continue
		}
		mapped = append(mapped, current)
	}
	ack.ranges = mapped
	return ack
}

func skipVarints(data []byte, off *int, count int) error {
	for range count {
		if _, err := varintAt(data, off); err != nil {
			return err
		}
	}
	return nil
}

func frameEnd(data []byte, start int) (int, error) {
	if start >= len(data) {
		return start, errors.New("short frame")
	}
	frameType := data[start]
	off := start + 1
	switch {
	case frameType == 0x00 || frameType == 0x01 || frameType == 0x1e:
		return off, nil
	case frameType == 0x02 || frameType == 0x03:
		_, end, err := parseAckFrame(data, off, frameType)
		return end, err
	case frameType == 0x04:
		err := skipVarints(data, &off, 3)
		return off, err
	case frameType == 0x05:
		err := skipVarints(data, &off, 2)
		return off, err
	case frameType == 0x06 || frameType == 0x07:
		if frameType == 0x06 {
			if _, err := varintAt(data, &off); err != nil {
				return off, err
			}
		}
		length, err := varintAt(data, &off)
		if err != nil || length > uint64(len(data)-off) {
			return off, errors.New("short frame")
		}
		return off + int(length), nil
	case frameType >= 0x08 && frameType <= 0x0f:
		if _, err := varintAt(data, &off); err != nil {
			return off, err
		}
		if frameType&0x04 != 0 {
			if _, err := varintAt(data, &off); err != nil {
				return off, err
			}
		}
		if frameType&0x02 == 0 {
			return len(data), nil
		}
		length, err := varintAt(data, &off)
		if err != nil || length > uint64(len(data)-off) {
			return off, errors.New("short STREAM frame")
		}
		return off + int(length), nil
	case frameType == 0x10 || frameType == 0x12 || frameType == 0x13 ||
		frameType == 0x14 || frameType == 0x16 || frameType == 0x17 ||
		frameType == 0x19:
		err := skipVarints(data, &off, 1)
		return off, err
	case frameType == 0x11 || frameType == 0x15:
		err := skipVarints(data, &off, 2)
		return off, err
	case frameType == 0x18:
		if err := skipVarints(data, &off, 2); err != nil {
			return off, err
		}
		if off >= len(data) {
			return off, errors.New("short NEW_CONNECTION_ID frame")
		}
		cidLen := int(data[off])
		off++
		if cidLen > 20 || off+cidLen+16 > len(data) {
			return off, errors.New("short NEW_CONNECTION_ID frame")
		}
		return off + cidLen + 16, nil
	case frameType == 0x1a || frameType == 0x1b:
		if off+8 > len(data) {
			return off, errors.New("short PATH frame")
		}
		return off + 8, nil
	case frameType == 0x1c || frameType == 0x1d:
		if _, err := varintAt(data, &off); err != nil {
			return off, err
		}
		if frameType == 0x1c {
			if _, err := varintAt(data, &off); err != nil {
				return off, err
			}
		}
		reasonLen, err := varintAt(data, &off)
		if err != nil || reasonLen > uint64(len(data)-off) {
			return off, errors.New("short CONNECTION_CLOSE frame")
		}
		return off + int(reasonLen), nil
	case frameType == 0x30 || frameType == 0x31:
		if frameType == 0x30 {
			return len(data), nil
		}
		length, err := varintAt(data, &off)
		if err != nil || length > uint64(len(data)-off) {
			return off, errors.New("short DATAGRAM frame")
		}
		return off + int(length), nil
	default:
		return off, errors.New("unsupported frame")
	}
}

func rewriteAckFrames(plaintext []byte, first uint64) ([]byte, error) {
	out := make([]byte, 0, len(plaintext))
	for off := 0; off < len(plaintext); {
		start := off
		frameType := plaintext[off]
		if frameType == 0x02 || frameType == 0x03 {
			ack, end, err := parseAckFrame(plaintext, off+1, frameType)
			if err != nil {
				return nil, err
			}
			out, err = appendAckFrame(out, remapAck(ack, first))
			if err != nil {
				return nil, err
			}
			off = end
			continue
		}
		end, err := frameEnd(plaintext, start)
		if err != nil {
			return nil, err
		}
		out = append(out, plaintext[start:end]...)
		off = end
	}
	return out, nil
}
