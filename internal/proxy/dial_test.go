package proxy

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
	"time"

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

func TestBuildFakePayloadTLSBadFake(t *testing.T) {
	hello := captureTestClientHello(t, "www.example.com")
	offset, length, _ := tlsutil.GetSNI(hello)

	fake, _ := buildFakePayload(hello, offset, length, 0, config.TLSHintBadFake)
	if len(fake) != len(hello) {
		t.Fatalf("fake len = %d, want %d", len(fake), len(hello))
	}
	// Handshake length bytes must remain intact when cipher_suites is replaced.
	if !bytes.Equal(fake[6:9], hello[6:9]) {
		t.Fatalf("handshake length modified unexpectedly: got %x, want %x", fake[6:9], hello[6:9])
	}
	sidLen := int(fake[43])
	csOff := 44 + sidLen
	csLen := int(fake[csOff])<<8 | int(fake[csOff+1])
	if csLen < 2 || csLen%2 != 0 {
		t.Fatalf("unexpected cipher_suites len %d", csLen)
	}
	for i := csOff + 2; i < csOff+2+csLen; i += 2 {
		if fake[i] != 0x0a || fake[i+1] != 0x0a {
			t.Fatalf("cipher suite at %d = %02x%02x, want 0a0a", i, fake[i], fake[i+1])
		}
	}

	// Fallback on truncated ClientHello: corrupts handshake length bytes [6:9].
	trunc := append([]byte{0x16, 0x03, 0x01, 0x00, 0x18, 0x01, 0x00, 0x00, 0x14, 0x03, 0x03}, []byte("a.example.com")...)
	fakeTrunc, _ := buildFakePayload(trunc, 11, len("a.example.com"), 0, config.TLSHintBadFake)
	if !bytes.Equal(fakeTrunc[6:9], []byte{0x00, 0x00, 0x01}) {
		t.Fatalf("truncated fallback handshake len = %x, want 000001", fakeTrunc[6:9])
	}
}

func TestTLSBadFakeRetryAndPrefixConn(t *testing.T) {
	if !isTLSFatalHandshakeAlert([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40}) {
		t.Fatal("expected handshake_failure (40) alert to match")
	}
	if !isTLSFatalHandshakeAlert([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 50}) {
		t.Fatal("expected decode_error (50) alert to match")
	}
	if isTLSFatalHandshakeAlert([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 40}) {
		t.Fatal("expected warning-level alert not to match")
	}
	if isTLSFatalHandshakeAlert([]byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 40}) {
		t.Fatal("expected ServerHello record not to match")
	}

	hello := captureTestClientHello(t, "www.example.com")
	outbound := &config.Outbound{
		Timeout: 1000,
		Hints:   packet.Hints{TLS: config.TLSHintBadFake},
	}

	attempts := 0
	conn, _, err := dialWithBadFakeRetry(outbound, "www.example.com", hello, func() (net.Conn, packet.PacketSender, error) {
		attempts++
		c, s := net.Pipe()
		go func(n int) {
			defer s.Close()
			if n <= 2 {
				_, _ = s.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40})
				return
			}
			_, _ = s.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 'O', 'K', '!', '!'})
		}(attempts)
		return c, nil, nil
	})
	if err != nil {
		t.Fatalf("dialWithBadFakeRetry: %v", err)
	}
	defer conn.Close()
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}

	got := make([]byte, 9)
	if _, err := conn.Read(got[:5]); err != nil {
		t.Fatalf("first read: %v", err)
	}
	if _, err := conn.Read(got[5:]); err != nil {
		t.Fatalf("second read: %v", err)
	}
	if !bytes.Equal(got, []byte{0x16, 0x03, 0x03, 0x00, 0x04, 'O', 'K', '!', '!'}) {
		t.Fatalf("replayed bytes = %x, want ServerHello payload", got)
	}
}

func TestSendMagicPacketRaceSkipsSleep(t *testing.T) {
	backend := &recordingBackend{}
	connInfo := &packet.ConnectionInfo{}
	sender := packet.NewBackendSender(backend, connInfo)

	start := time.Now()
	if err := sendMagicPacket(sender, []byte("hello"), config.TCPHintBadOpt|config.TCPHintRace, 64, 1, 1460); err != nil {
		t.Fatalf("sendMagicPacket(race): %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 10*time.Millisecond {
		t.Fatalf("sendMagicPacket with TCPHintRace took %v, expected <10ms", elapsed)
	}
}

func TestSendMagicPacketIPv6ExtHeaderMSS(t *testing.T) {
	backend := &recordingBackend{stubBackend: stubBackend{injection: true}}
	connInfo := &packet.ConnectionInfo{}
	sender := packet.NewBackendSender(backend, connInfo)

	payload := bytes.Repeat([]byte("A"), 1300)
	if err := sendMagicPacket(sender, payload, config.TCPHintIPv6AH|config.TCPHintRace, 64, 1, 0); err != nil {
		t.Fatalf("sendMagicPacket(ipv6-ah): %v", err)
	}
	// Default safeMSS(0) is 1220; AH header is 24 bytes -> chunk size 1196, remainder 104.
	if len(backend.magicCalls) != 2 {
		t.Fatalf("ModifyAndSendPacket calls = %d, want 2", len(backend.magicCalls))
	}
	if len(backend.magicCalls[0].payload) != 1196 || len(backend.magicCalls[1].payload) != 104 {
		t.Fatalf("chunk sizes = [%d, %d], want [1196, 104]", len(backend.magicCalls[0].payload), len(backend.magicCalls[1].payload))
	}
}

func TestWriteUserspacePayloadRandFlowToggle(t *testing.T) {
	origSend := sendWithOption
	origFlow := setIPv6AutoFlowLabel
	defer func() {
		sendWithOption = origSend
		setIPv6AutoFlowLabel = origFlow
	}()

	var toggles []bool
	setIPv6AutoFlowLabel = func(_ net.Conn, enable bool) error {
		toggles = append(toggles, enable)
		return nil
	}
	sendWithOption = func(conn net.Conn, payload, _ []byte, _, _ int) error {
		_, err := conn.Write(payload)
		return err
	}

	header := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	offset := bytes.Index(header, []byte("example.com"))
	length := len("example.com")

	// 1. Standalone rand-flow: splits at SNI midpoint and alternates true/false across both segments.
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	var chunks [][]byte
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 256)
		for range 2 {
			n, err := s1.Read(buf)
			if err != nil {
				return
			}
			chunks = append(chunks, bytes.Clone(buf[:n]))
		}
	}()

	if err := writeUserspacePayload(c1, header, offset, length, config.TCPHintRandFlow, 64); err != nil {
		t.Fatalf("writeUserspacePayload(rand-flow): %v", err)
	}
	<-readDone
	cut := offset + length/2
	if len(chunks) != 2 || !bytes.Equal(chunks[0], header[:cut]) || !bytes.Equal(chunks[1], header[cut:]) {
		t.Fatalf("standalone rand-flow chunks = %q, want [%q, %q]", chunks, header[:cut], header[cut:])
	}
	wantSingle := []bool{true, false}
	if len(toggles) != len(wantSingle) || toggles[0] != wantSingle[0] || toggles[1] != wantSingle[1] {
		t.Fatalf("standalone rand-flow toggles = %v, want %v", toggles, wantSingle)
	}

	// 2. tcp-frag + rand-flow: alternates true/false across 4 segments and restores false on exit.
	toggles = nil
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	go func() {
		buf := make([]byte, 256)
		for {
			if _, err := s2.Read(buf); err != nil {
				return
			}
		}
	}()

	if err := writeUserspacePayload(c2, header, offset, length, config.TCPHintFrag|config.TCPHintRandFlow, 64); err != nil {
		t.Fatalf("writeUserspacePayload(frag+rand-flow): %v", err)
	}
	wantFrag := []bool{true, false, true, false}
	if len(toggles) != len(wantFrag) {
		t.Fatalf("frag+rand-flow toggles = %v, want %v", toggles, wantFrag)
	}
	for i := range wantFrag {
		if toggles[i] != wantFrag[i] {
			t.Fatalf("frag+rand-flow toggles[%d] = %v, want %v (all=%v)", i, toggles[i], wantFrag[i], toggles)
		}
	}
}
