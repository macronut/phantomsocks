package quic

import "testing"

func BenchmarkCryptoMerge(b *testing.B) {
	var frames []byte
	for i := range 32 {
		frames = append(frames, quicFrameCrypto, byte(i), 1, byte(i))
	}
	for b.Loop() {
		var stream []byte
		var covered []bool
		if err := mergeInitialCryptoFrames(frames, &stream, &covered); err != nil {
			b.Fatal(err)
		}
	}
}
