package quic

import (
	"net"
	"testing"
	"time"
)

type discardConn struct{}

func (discardConn) Read([]byte) (int, error)         { return 0, nil }
func (discardConn) Write(b []byte) (int, error)      { return len(b), nil }
func (discardConn) Close() error                     { return nil }
func (discardConn) LocalAddr() net.Addr              { return nil }
func (discardConn) RemoteAddr() net.Addr             { return nil }
func (discardConn) SetDeadline(time.Time) error      { return nil }
func (discardConn) SetReadDeadline(time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }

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

func BenchmarkShortHeader1RTTPassthrough(b *testing.B) {
	rewriter := &InitialRewriter{}
	opts := WriteOptions{FakeTTL: 3, BogusCrypto: true, PrefixACK: true}
	pkt := make([]byte, 1200)
	pkt[0] = 0x43 // 1-RTT short header
	var conn discardConn

	b.ReportAllocs()
	b.Run("WriteDatagram", func(b *testing.B) {
		for b.Loop() {
			if err := WriteDatagram(conn, pkt, opts, rewriter); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("RewriteServer", func(b *testing.B) {
		for b.Loop() {
			if out := rewriter.RewriteServer(pkt); len(out) != len(pkt) {
				b.Fatal("unexpected length")
			}
		}
	})
}
