package quic

import (
	"bytes"
	"io"
	"testing"
)

func TestVarintRoundTrip(t *testing.T) {
	vals := []uint64{0, 1, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1}
	for _, v := range vals {
		enc := AppendVarint(nil, v)
		if len(enc) != VarintLen(v) {
			t.Fatalf("VarintLen(%d) = %d, encoded len = %d", v, VarintLen(v), len(enc))
		}
		got, n, err := ParseVarint(enc)
		if err != nil || n != len(enc) || got != v {
			t.Fatalf("ParseVarint(%d) = (%d, %d, %v)", v, got, n, err)
		}
		gotB, err := ReadVarint(bytes.NewReader(enc))
		if err != nil || gotB != v {
			t.Fatalf("ReadVarint(%d) = (%d, %v)", v, gotB, err)
		}
		// Test non-ByteReader path in ReadVarintFromReader.
		gotR, err := ReadVarintFromReader(struct{ io.Reader }{bytes.NewReader(enc)})
		if err != nil || gotR != v {
			t.Fatalf("ReadVarintFromReader(%d) = (%d, %v)", v, gotR, err)
		}
		if len(enc) > 1 {
			if _, err := ReadVarintFromReader(struct{ io.Reader }{bytes.NewReader(enc[:len(enc)-1])}); err != io.ErrUnexpectedEOF {
				t.Fatalf("truncated ReadVarintFromReader(%d) err = %v, want ErrUnexpectedEOF", v, err)
			}
		}
	}
}

func TestCapsuleParserRoundTrip(t *testing.T) {
	var stream []byte
	stream = AppendCapsule(stream, 0x99, []byte("skip-me"))
	stream = AppendCapsule(stream, 0x00, []byte("hello"))

	p := NewCapsuleParser(bytes.NewReader(stream))
	ct, cr, err := p.Next()
	if err != nil || ct != 0x99 || cr.N != 7 {
		t.Fatalf("first capsule = (%x, %d, %v)", ct, cr.N, err)
	}
	// Intentionally skip reading first capsule; Next must discard it cleanly.
	ct, cr, err = p.Next()
	if err != nil || ct != 0x00 {
		t.Fatalf("second capsule = (%x, %v)", ct, err)
	}
	payload, err := io.ReadAll(cr)
	if err != nil || string(payload) != "hello" {
		t.Fatalf("second payload = (%q, %v)", payload, err)
	}
	if _, _, err := p.Next(); err != io.EOF {
		t.Fatalf("trailing Next() err = %v, want io.EOF", err)
	}
}
