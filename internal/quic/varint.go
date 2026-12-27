package quic

import (
	"fmt"
	"io"
)

const (
	varintMax1 = (1 << 6) - 1
	varintMax2 = (1 << 14) - 1
	varintMax4 = (1 << 30) - 1
	varintMax8 = (1 << 62) - 1
)

// VarintLen returns the encoded RFC 9000 Section 16 length of v (1, 2, 4, or 8 bytes).
func VarintLen(v uint64) int {
	switch {
	case v <= varintMax1:
		return 1
	case v <= varintMax2:
		return 2
	case v <= varintMax4:
		return 4
	case v <= varintMax8:
		return 8
	default:
		panic(fmt.Sprintf("varint value %d exceeds RFC 9000 maximum", v))
	}
}

// AppendVarint appends v encoded as an RFC 9000 variable-length integer to b.
func AppendVarint(b []byte, v uint64) []byte {
	switch {
	case v <= varintMax1:
		return append(b, byte(v))
	case v <= varintMax2:
		return append(b, 0x40|byte(v>>8), byte(v))
	case v <= varintMax4:
		return append(b, 0x80|byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	case v <= varintMax8:
		return append(b,
			0xc0|byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v),
		)
	default:
		panic(fmt.Sprintf("varint value %d exceeds RFC 9000 maximum", v))
	}
}

// ParseVarint decodes an RFC 9000 variable-length integer from b.
func ParseVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	length := 1 << (b[0] >> 6)
	if len(b) < length {
		return 0, 0, io.ErrUnexpectedEOF
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, length, nil
}

// ReadVarint decodes an RFC 9000 variable-length integer from r.
func ReadVarint(r io.ByteReader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	length := 1 << (first >> 6)
	v := uint64(first & 0x3f)
	for i := 1; i < length; i++ {
		b, err := r.ReadByte()
		if err != nil {
			if err == io.EOF {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		v = (v << 8) | uint64(b)
	}
	return v, nil
}

type readerByteReader struct {
	r io.Reader
	b [1]byte
}

func (r *readerByteReader) ReadByte() (byte, error) {
	if _, err := io.ReadFull(r.r, r.b[:]); err != nil {
		return 0, err
	}
	return r.b[0], nil
}

// ReadVarintFromReader decodes an RFC 9000 variable-length integer from any io.Reader.
func ReadVarintFromReader(r io.Reader) (uint64, error) {
	if br, ok := r.(io.ByteReader); ok {
		return ReadVarint(br)
	}
	return ReadVarint(&readerByteReader{r: r})
}
