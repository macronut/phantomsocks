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

func (s stubBackend) Name() string                   { return "stub" }
func (s stubBackend) Hints() map[string]packet.Hints { return nil }
func (s stubBackend) SupportsInjection() bool        { return s.injection }
func (s stubBackend) SupportsTFOInjection() bool     { return s.tfoInjection }
func (s stubBackend) DefaultDevice() string          { return "" }
func (s stubBackend) StartMonitor([]string) bool     { return false }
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

func TestWriteUserspacePayloadOOB(t *testing.T) {
	hello := captureTestClientHello(t, "www.example.com")
	offset, length, _ := tlsutil.GetSNI(hello)
	if length == 0 {
		t.Fatal("expected SNI in ClientHello")
	}

	origSend := sendWithOption
	defer func() { sendWithOption = origSend }()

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
		oobPos = normalStream.Len()
		return nil
	}

	stream := &recordingConn{
		onWrite: func(p []byte) {
			normalStream.Write(p)
		},
	}

	if err := writeUserspacePayload(stream, hello, offset, length, config.TCPHintOOB, 0); err != nil {
		t.Fatalf("writeUserspacePayload: %v", err)
	}

	if len(calls) != 1 || !bytes.Equal(calls[0].oob, []byte{0}) {
		t.Fatalf("unexpected OOB calls: %+v", calls)
	}
	if wantCut := offset + length/2; oobPos != wantCut {
		t.Fatalf("OOB 0x00 insertion offset = %d, want %d", oobPos, wantCut)
	}
	if !bytes.Equal(normalStream.Bytes(), hello) {
		t.Fatalf("reassembled stream mismatch: got %d bytes, want %d bytes", normalStream.Len(), len(hello))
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

func TestWriteInjectionPayload(t *testing.T) {
	hello := captureTestClientHello(t, "www.example.com")
	offset, length, _ := tlsutil.GetSNI(hello)
	fakePayload := make([]byte, len(hello))
	copy(fakePayload, hello)
	cut := offset + length/2

	var normalStream bytes.Buffer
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

	if err := writeInjectionPayload(packet.NewBackendSender(backend, connInfo), stream, hello, fakePayload, offset, cut, config.TCPHintTTL, 3, 0); err != nil {
		t.Fatalf("writeInjectionPayload: %v", err)
	}

	mss := safeMSS(0)
	wantMagic := ((len(fakePayload) + mss - 1) / mss) * 2
	if len(backend.magicCalls) != wantMagic {
		t.Fatalf("ModifyAndSendPacket calls = %d, want %d", len(backend.magicCalls), wantMagic)
	}
	if !bytes.Equal(normalStream.Bytes(), hello) {
		t.Fatalf("reassembled stream mismatch: got %d bytes, want %d bytes", normalStream.Len(), len(hello))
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
