package proxy

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/tlsutil"
)

type stubBackend struct {
	injection    bool
	tfoInjection bool
}

func (s stubBackend) Name() string               { return "stub" }
func (s stubBackend) Hints() map[string]packet.Hints { return nil }
func (s stubBackend) SupportsInjection() bool    { return s.injection }
func (s stubBackend) SupportsTFOInjection() bool { return s.tfoInjection }
func (s stubBackend) DefaultDevice() string      { return "" }
func (s stubBackend) StartMonitor([]string) bool { return false }
func (s stubBackend) DialConnInfo(*net.TCPAddr, *net.TCPAddr, packet.DialConfig, []byte) (net.Conn, *packet.ConnectionInfo, error) {
	return nil, nil, nil
}
func (s stubBackend) ModifyAndSendPacket(*packet.ConnectionInfo, []byte, uint32, uint8, int) error {
	return nil
}
func (s stubBackend) SendUDPPacket(*net.UDPAddr, *net.UDPAddr, []byte, uint8) error { return nil }
func (s stubBackend) Redirect(string, int, bool)                                    {}
func (s stubBackend) RedirectDNS(func(string, []byte) ([]byte, bool))               {}

func TestShouldUseInjectionForTFO(t *testing.T) {
	user := stubBackend{injection: false, tfoInjection: false}
	linuxRoot := stubBackend{injection: true, tfoInjection: false}
	winDivert := stubBackend{injection: true, tfoInjection: true}

	tests := []struct {
		name    string
		backend packet.Backend
		hint    uint32
		want    bool
	}{
		{"user tfo", user, config.TCPHintTFO, false},
		{"user ttl+tfo", user, config.TCPHintTTL | config.TCPHintTFO, false},
		{"linux rawsocket ttl", linuxRoot, config.TCPHintTTL, true},
		{"linux rawsocket tfo", linuxRoot, config.TCPHintTFO, false},
		{"linux rawsocket ttl+tfo uses kernel TFO", linuxRoot, config.TCPHintTTL | config.TCPHintTFO, false},
		{"windivert tfo uses injection", winDivert, config.TCPHintTFO, true},
		{"windivert ttl+tfo uses injection", winDivert, config.TCPHintTTL | config.TCPHintTFO, true},
		{"windivert ttl uses injection", winDivert, config.TCPHintTTL, true},
		{"windivert plain tcp-frag uses userspace", winDivert, config.TCPHintFrag, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldUseInjection(tc.backend, tc.hint); got != tc.want {
				t.Fatalf("shouldUseInjection(%s, %#x) = %v, want %v", tc.name, tc.hint, got, tc.want)
			}
		})
	}
}

func captureTestClientHello(t *testing.T, sni string) []byte {
	t.Helper()
	conn := &chunkedConn{Reader: bytes.NewReader(nil)}
	cli := tls.Client(conn, &tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
	})
	_ = cli.Handshake()
	var buf bytes.Buffer
	for _, c := range conn.chunks {
		buf.WriteString(c)
	}
	if buf.Len() < 10 {
		t.Fatalf("failed to capture ClientHello: len=%d", buf.Len())
	}
	return buf.Bytes()
}

type oobSendCall struct {
	payload []byte
	oob     []byte
	tos     int
	ttl     int
}

func TestWriteUserspacePayloadOOBInsertionPoints(t *testing.T) {
	hello := captureTestClientHello(t, "www.example.com")
	origOffset, origLen, _ := tlsutil.GetSNI(hello)
	if origLen == 0 {
		t.Fatal("expected SNI in ClientHello")
	}

	fragHello, fragOffset := tlsutil.FragmentClientHello(hello, origOffset, origLen, tlsutil.FragmentOptions{SplitSNI: true})
	if fragOffset != origOffset+2 {
		t.Fatalf("fragOffset = %d, want %d", fragOffset, origOffset+2)
	}

	origSend := sendWithOption
	defer func() { sendWithOption = origSend }()

	type oobCase struct {
		name      string
		payload   []byte
		offset    int
		length    int
		tcpHint   uint32
		ttl       byte
		wantCut   int
		wantCalls int
	}

	tests := []oobCase{
		{
			name:      "oob",
			payload:   hello,
			offset:    origOffset,
			length:    origLen,
			tcpHint:   config.TCPHintOOB,
			wantCut:   origOffset + origLen/2,
			wantCalls: 1,
		},
		{
			name:      "oob+ttl",
			payload:   hello,
			offset:    origOffset,
			length:    origLen,
			tcpHint:   config.TCPHintOOB | config.TCPHintTTL,
			ttl:       3,
			wantCut:   origOffset + origLen/2,
			wantCalls: 2,
		},
		{
			name:      "oob+tcp-frag",
			payload:   hello,
			offset:    origOffset,
			length:    origLen,
			tcpHint:   config.TCPHintOOB | config.TCPHintFrag,
			wantCut:   origOffset + origLen/2,
			wantCalls: 1,
		},
		{
			name:      "oob+tls-frag",
			payload:   fragHello,
			offset:    fragOffset,
			length:    origLen,
			tcpHint:   config.TCPHintOOB,
			wantCut:   origOffset + 2 + origLen/2,
			wantCalls: 1,
		},
		{
			name:      "oob+ttl+tls-frag",
			payload:   fragHello,
			offset:    fragOffset,
			length:    origLen,
			tcpHint:   config.TCPHintOOB | config.TCPHintTTL,
			ttl:       3,
			wantCut:   origOffset + 2 + origLen/2,
			wantCalls: 2,
		},
		{
			name:      "oob+tcp-frag+tls-frag",
			payload:   fragHello,
			offset:    fragOffset,
			length:    origLen,
			tcpHint:   config.TCPHintOOB | config.TCPHintFrag,
			wantCut:   origOffset + 2 + origLen/2,
			wantCalls: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls []oobSendCall
			var normalStream bytes.Buffer
			var oobPos int

			sendWithOption = func(c net.Conn, payload, oob []byte, tos, ttl int) error {
				calls = append(calls, oobSendCall{
					payload: append([]byte(nil), payload...),
					oob:     append([]byte(nil), oob...),
					tos:     tos,
					ttl:     ttl,
				})
				normalStream.Write(payload)
				if len(oob) == 2 {
					// In oob+ttl first call, both bytes are real payload bytes.
					normalStream.Write(oob)
				} else if len(oob) == 1 {
					// Single-byte urgent marker (0x00) is discarded by server.
					oobPos = normalStream.Len()
				}
				return nil
			}

			stream := &recordingConn{
				onWrite: func(p []byte) {
					normalStream.Write(p)
				},
			}

			if err := writeUserspacePayload(stream, tc.payload, tc.offset, tc.length, tc.tcpHint, tc.ttl); err != nil {
				t.Fatalf("writeUserspacePayload: %v", err)
			}

			if len(calls) != tc.wantCalls {
				t.Fatalf("sendWithOption calls = %d, want %d", len(calls), tc.wantCalls)
			}
			lastCall := calls[len(calls)-1]
			if !bytes.Equal(lastCall.oob, []byte{0}) {
				t.Fatalf("final OOB bytes = %x, want [00]", lastCall.oob)
			}
			if oobPos != tc.wantCut {
				t.Fatalf("OOB 0x00 insertion offset = %d, want %d", oobPos, tc.wantCut)
			}
			if !bytes.Equal(normalStream.Bytes(), tc.payload) {
				t.Fatalf("reassembled stream mismatch: got %d bytes, want %d bytes", normalStream.Len(), len(tc.payload))
			}
			if tc.tcpHint&config.TCPHintTTL != 0 {
				if calls[0].ttl != int(tc.ttl) || calls[1].ttl != 64 {
					t.Fatalf("unexpected TTLs: first=%d second=%d, want %d and 64", calls[0].ttl, calls[1].ttl, tc.ttl)
				}
			}
		})
	}
}

type recordingConn struct {
	chunkedConn
	onWrite func([]byte)
}

func (c *recordingConn) Write(p []byte) (int, error) {
	if c.onWrite != nil {
		c.onWrite(p)
	}
	return len(p), nil
}

type magicSendCall struct {
	seq     uint32
	payload []byte
	hint    uint32
	ttl     uint8
	count   int
}

type recordingBackend struct {
	stubBackend
	magicCalls []magicSendCall
}

func (b *recordingBackend) ModifyAndSendPacket(connInfo *packet.ConnectionInfo, payload []byte, tcpHint uint32, ttl uint8, count int) error {
	b.magicCalls = append(b.magicCalls, magicSendCall{
		seq:     connInfo.Seq(),
		payload: append([]byte(nil), payload...),
		hint:    tcpHint,
		ttl:     ttl,
		count:   count,
	})
	return nil
}

func TestWriteInjectionPayloadIndependentOOBAndTTL(t *testing.T) {
	hello := captureTestClientHello(t, "www.example.com")
	origOffset, origLen, _ := tlsutil.GetSNI(hello)
	fragHello, fragOffset := tlsutil.FragmentClientHello(hello, origOffset, origLen, tlsutil.FragmentOptions{SplitSNI: true})
	fakePayload := make([]byte, len(fragHello))
	copy(fakePayload, fragHello)
	cut := fragOffset + origLen/2

	origSend := sendWithOption
	defer func() { sendWithOption = origSend }()

	chunks := func(n int) int {
		if n == 0 {
			return 1
		}
		return (n + 1219) / 1220
	}
	fakeChunks := chunks(len(fragHello))
	tailChunks := chunks(len(fragHello) - cut)

	tests := []struct {
		name           string
		tcpHint        uint32
		wantOOBCalls   int
		wantMagicCalls int
	}{
		{
			name:           "ttl only",
			tcpHint:        config.TCPHintTTL,
			wantOOBCalls:   0,
			wantMagicCalls: fakeChunks * 2,
		},
		{
			name:           "oob+ttl",
			tcpHint:        config.TCPHintOOB | config.TCPHintTTL,
			wantOOBCalls:   1,
			wantMagicCalls: fakeChunks * 2,
		},
		{
			name:           "oob+ttl+tcp-frag",
			tcpHint:        config.TCPHintOOB | config.TCPHintTTL | config.TCPHintFrag,
			wantOOBCalls:   1,
			wantMagicCalls: fakeChunks * 2,
		},
		{
			name:           "oob+ttl+reverse",
			tcpHint:        config.TCPHintOOB | config.TCPHintTTL | config.TCPHintReverse,
			wantOOBCalls:   1,
			wantMagicCalls: fakeChunks + tailChunks,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var oobCalls []oobSendCall
			var normalStream bytes.Buffer
			var oobPos int

			sendWithOption = func(c net.Conn, payload, oob []byte, tos, ttl int) error {
				oobCalls = append(oobCalls, oobSendCall{
					payload: append([]byte(nil), payload...),
					oob:     append([]byte(nil), oob...),
					tos:     tos,
					ttl:     ttl,
				})
				normalStream.Write(payload)
				oobPos = normalStream.Len()
				return nil
			}

			stream := &recordingConn{
				onWrite: func(p []byte) {
					normalStream.Write(p)
				},
			}
			backend := &recordingBackend{stubBackend: stubBackend{injection: true}}
			connInfo := &packet.ConnectionInfo{}
			const initSeq uint32 = 1000
			connInfo.SetSeq(initSeq)
			tracksSeq := connInfo.Seq() == initSeq

			if err := writeInjectionPayload(packet.NewBackendSender(backend, connInfo), stream, fragHello, fakePayload, cut, tc.tcpHint, 3); err != nil {
				t.Fatalf("writeInjectionPayload: %v", err)
			}

			if len(backend.magicCalls) != tc.wantMagicCalls {
				t.Fatalf("ModifyAndSendPacket calls = %d, want %d", len(backend.magicCalls), tc.wantMagicCalls)
			}
			if len(oobCalls) != tc.wantOOBCalls {
				t.Fatalf("sendWithOption calls = %d, want %d", len(oobCalls), tc.wantOOBCalls)
			}

			if tc.wantOOBCalls > 0 {
				if !bytes.Equal(oobCalls[0].oob, []byte{0}) || oobCalls[0].ttl != 0 {
					t.Fatalf("OOB call = (oob=%x, ttl=%d), want ([00], 0)", oobCalls[0].oob, oobCalls[0].ttl)
				}
				if oobPos != cut {
					t.Fatalf("OOB 0x00 insertion offset = %d, want %d", oobPos, cut)
				}
			}

			if tc.tcpHint&config.TCPHintReverse == 0 {
				if !bytes.Equal(normalStream.Bytes(), fragHello) {
					t.Fatalf("reassembled stream mismatch: got %d bytes, want %d bytes", normalStream.Len(), len(fragHello))
				}
			} else {
				if tracksSeq && backend.magicCalls[fakeChunks].seq != initSeq+uint32(cut)+1 {
					t.Fatalf("reverse second-half seq = %d, want %d", backend.magicCalls[fakeChunks].seq, initSeq+uint32(cut)+1)
				}
			}

			if tracksSeq {
				wantSeq := initSeq + uint32(len(fragHello))
				if tc.wantOOBCalls > 0 {
					wantSeq++
				}
				if connInfo.Seq() != wantSeq {
					t.Fatalf("final seq = %d, want %d", connInfo.Seq(), wantSeq)
				}
			}
		})
	}
}

func TestWriteInjectionPayloadDF(t *testing.T) {
	hello := captureTestClientHello(t, "www.example.com")
	origOffset, origLen, _ := tlsutil.GetSNI(hello)
	fakePayload := make([]byte, len(hello))
	cut := origOffset + origLen/2

	var writes [][]byte
	stream := &recordingConn{
		onWrite: func(p []byte) {
			writes = append(writes, bytes.Clone(p))
		},
	}
	backend := &recordingBackend{stubBackend: stubBackend{injection: true}}
	connInfo := &packet.ConnectionInfo{}
	const initSeq uint32 = 2000
	connInfo.SetSeq(initSeq)
	tracksSeq := connInfo.Seq() == initSeq

	if err := writeInjectionPayload(packet.NewBackendSender(backend, connInfo), stream, hello, fakePayload, cut, config.TCPHintTTL|config.TCPHintDF, 3); err != nil {
		t.Fatalf("writeInjectionPayload(DF): %v", err)
	}

	wantMagic := (len(fakePayload) + 1219) / 1220
	if len(backend.magicCalls) != wantMagic {
		t.Fatalf("ModifyAndSendPacket calls = %d, want %d", len(backend.magicCalls), wantMagic)
	}
	for i, call := range backend.magicCalls {
		if call.count != 2 {
			t.Fatalf("magicCalls[%d].count = %d, want 2", i, call.count)
		}
	}
	if len(writes) != 1 || !bytes.Equal(writes[0], hello) {
		t.Fatalf("expected single unsplit write of %d bytes, got %d writes", len(hello), len(writes))
	}
	if tracksSeq && connInfo.Seq() != initSeq+uint32(len(hello)) {
		t.Fatalf("final seq = %d, want %d", connInfo.Seq(), initSeq+uint32(len(hello)))
	}
}

func TestWriteUserspacePayloadFragValidTOS(t *testing.T) {
	origSend := sendWithOption
	defer func() { sendWithOption = origSend }()

	hello := captureTestClientHello(t, "www.example.com")
	offset, length, _ := tlsutil.GetSNI(hello)

	var calls []oobSendCall
	var reassembled bytes.Buffer
	sendWithOption = func(c net.Conn, payload, oob []byte, tos, ttl int) error {
		calls = append(calls, oobSendCall{
			payload: bytes.Clone(payload),
			oob:     bytes.Clone(oob),
			tos:     tos,
			ttl:     ttl,
		})
		reassembled.Write(payload)
		return nil
	}

	if err := writeUserspacePayload(&recordingConn{}, hello, offset, length, config.TCPHintFrag, 0); err != nil {
		t.Fatalf("writeUserspacePayload(TCPHintFrag): %v", err)
	}
	if len(calls) != 4 {
		t.Fatalf("sendWithOption calls = %d, want 4", len(calls))
	}
	for i, c := range calls {
		if c.tos < 1 || c.tos > 255 || c.tos&0x03 != 0 {
			t.Fatalf("call[%d] tos = %d, want valid non-zero DSCP byte in [4, 252]", i, c.tos)
		}
	}
	if !bytes.Equal(reassembled.Bytes(), hello) {
		t.Fatal("reassembled fragmented payload mismatch")
	}
}
