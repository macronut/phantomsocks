package tlsutil

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"
)

func TestReadClientHelloRecords(t *testing.T) {
	wire := []byte{22, 3, 1, 0, 2, 1, 0, 22, 3, 3, 0, 3, 0, 3, 42, 22, 3, 3, 0, 2, 43, 44}
	for n := 1; n <= len(wire); n++ {
		r := bytes.NewReader(append(bytes.Clone(wire[n:]), 99))
		got, err := ReadClientHello(iotest.OneByteReader(r), bytes.Clone(wire[:n]))
		if err != nil || !bytes.Equal(got, wire) || r.Len() != 1 {
			t.Fatalf("initial=%d: %x %v remaining=%d", n, got, err, r.Len())
		}
	}
	trailing := append(bytes.Clone(wire), 99)
	if got, err := ReadClientHello(bytes.NewReader(nil), trailing); err != nil || !bytes.Equal(got, trailing) {
		t.Fatal("lost trailing bytes")
	}
	if _, err := ReadClientHello(bytes.NewReader(nil), wire[:len(wire)-1]); err != io.EOF {
		t.Fatalf("truncated record: %v", err)
	}
	if _, err := ReadClientHello(bytes.NewReader(nil), []byte{22, 3, 1, 0, 4, 1, 255, 255, 255}); err != io.ErrShortBuffer {
		t.Fatalf("oversize: %v", err)
	}
}
