package quic

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

// ParseCapsuleProtocolHeader parses an RFC 9297 Section 3.4 Capsule-Protocol header.
func ParseCapsuleProtocolHeader(values []string) (bool, error) {
	if len(values) == 0 {
		return false, errors.New("missing Capsule-Protocol response header")
	}
	if len(values) > 1 {
		return false, errors.New("multiple Capsule-Protocol response headers")
	}
	item, _, _ := strings.Cut(strings.TrimSpace(values[0]), ";")
	switch strings.TrimSpace(item) {
	case "?1":
		return true, nil
	case "?0":
		return false, nil
	default:
		return false, fmt.Errorf("invalid Capsule-Protocol header value %q", values[0])
	}
}

// AppendCapsule appends an RFC 9297 Section 3.2 capsule (type, length, value) to buf.
func AppendCapsule(buf []byte, capsuleType uint64, value []byte) []byte {
	buf = AppendVarint(buf, capsuleType)
	buf = AppendVarint(buf, uint64(len(value)))
	return append(buf, value...)
}

// CapsuleParser incrementally decodes RFC 9297 capsules from a byte stream.
type CapsuleParser struct {
	br  *bufio.Reader
	cur io.LimitedReader
}

// NewCapsuleParser wraps r in a buffered RFC 9297 capsule parser.
func NewCapsuleParser(r io.Reader) *CapsuleParser {
	return NewCapsuleParserSize(r, 32*1024)
}

// NewCapsuleParserSize wraps r in a buffered RFC 9297 capsule parser using the given buffer size.
func NewCapsuleParserSize(r io.Reader, size int) *CapsuleParser {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, size)
	}
	return &CapsuleParser{br: br}
}

// Next advances to the next capsule in the stream, discarding any unread bytes
// remaining from the previous capsule.
func (p *CapsuleParser) Next() (uint64, *io.LimitedReader, error) {
	if p.cur.N > 0 {
		if _, err := io.Copy(io.Discard, &p.cur); err != nil {
			return 0, nil, err
		}
	}
	ct, err := ReadVarint(p.br)
	if err != nil {
		return 0, nil, err
	}
	length, err := ReadVarint(p.br)
	if err != nil {
		if err == io.EOF {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	if length > math.MaxInt64 {
		return 0, nil, fmt.Errorf("capsule length %d overflows int64", length)
	}
	p.cur = io.LimitedReader{R: p.br, N: int64(length)}
	return ct, &p.cur, nil
}
