package proxy

import (
	"bytes"
	"crypto/tls"
	"net"
	"slices"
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
	onCall     func(magicSendCall)
}

func (b *recordingBackend) ModifyAndSendPacket(connInfo *packet.ConnectionInfo, payload []byte, tcpHint uint32, ttl uint8, count int) error {
	call := magicSendCall{
		seq:     connInfo.Seq(),
		payload: append([]byte(nil), payload...),
		hint:    tcpHint,
		ttl:     ttl,
		count:   count,
	}
	b.magicCalls = append(b.magicCalls, call)
	if b.onCall != nil {
		b.onCall(call)
	}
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

	if err := writeInjectionPayload(packet.NewBackendSender(backend, connInfo), stream, hello, fakePayload, offset, length, cut, config.TCPHintTTL, 3, 0); err != nil {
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

type remoteAddrConn struct {
	recordingConn
	remote net.Addr
}

func (c *remoteAddrConn) RemoteAddr() net.Addr { return c.remote }

func TestWriteInjectionPayloadRandFlow(t *testing.T) {
	// 420-byte payload with SNI/Host [138:154] (16 bytes) and cut=145:
	//   socket prefix:      [0:138]
	//   injected SNI:       16x1B chunks [138:139]..[153:154], 2 copies each
	//   socket tail:        fake[138:154] + header[154:420]
	header := make([]byte, 420)
	for i := range header {
		header[i] = byte('A' + (i % 26))
	}
	const (
		offset = 138
		length = 16
		cut    = 145
	)
	fake := bytes.Repeat([]byte("f"), len(header))
	v6Addr := &net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 443}
	v4Addr := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 443}

	wantSNI := make([][]byte, 0, length)
	wantSNISeqs := make([]uint32, 0, length)
	for i := offset; i < offset+length; i++ {
		wantSNI = append(wantSNI, header[i:i+1])
		wantSNISeqs = append(wantSNISeqs, uint32(i))
	}
	injectEvents := slices.Repeat([]string{"inject"}, length)
	wantTail := append(bytes.Clone(fake[offset:offset+length]), header[offset+length:]...)

	checkSNIChunks := func(t *testing.T, baseSeq uint32, calls []magicSendCall, tracksSeq bool) {
		t.Helper()
		if len(calls) != len(wantSNI) {
			t.Fatalf("len(sni calls) = %d, want %d", len(calls), len(wantSNI))
		}
		for i, want := range wantSNI {
			if !bytes.Equal(calls[i].payload, want) {
				t.Fatalf("sni[%d] mismatch: got len=%d, want len=%d", i, len(calls[i].payload), len(want))
			}
			if calls[i].count != randFlowCopyCount {
				t.Fatalf("sni[%d] count = %d, want %d", i, calls[i].count, randFlowCopyCount)
			}
			if calls[i].hint&config.TCPHintRandFlow == 0 {
				t.Fatalf("sni[%d] hint = %#x, missing TCPHintRandFlow", i, calls[i].hint)
			}
			if tracksSeq && calls[i].seq != baseSeq+wantSNISeqs[i] {
				t.Fatalf("sni[%d] seq = %d, want %d", i, calls[i].seq, baseSeq+wantSNISeqs[i])
			}
		}
	}

	type randFlowHarness struct {
		sender    packet.PacketSender
		stream    *remoteAddrConn
		backend   *recordingBackend
		info      *packet.ConnectionInfo
		tracksSeq bool
		writes    [][]byte
		events    []string
	}
	newHarness := func(remote net.Addr, baseSeq uint32, labelCall func(magicSendCall) string) *randFlowHarness {
		h := &randFlowHarness{
			info: &packet.ConnectionInfo{},
		}
		h.info.SetSeq(baseSeq)
		h.tracksSeq = h.info.Seq() == baseSeq
		h.stream = &remoteAddrConn{
			recordingConn: recordingConn{onWrite: func(p []byte) {
				h.writes = append(h.writes, bytes.Clone(p))
				h.events = append(h.events, "write")
			}},
			remote: remote,
		}
		h.backend = &recordingBackend{
			stubBackend: stubBackend{injection: true},
			onCall: func(c magicSendCall) {
				if labelCall != nil {
					h.events = append(h.events, labelCall(c))
				} else {
					h.events = append(h.events, "inject")
				}
			},
		}
		h.sender = packet.NewBackendSender(h.backend, h.info)
		return h
	}

	// 1. Standalone rand-flow on IPv6: socket sends prefix, injects SNI 1B x 2 copies, socket sends fakeSNI + real suffix.
	t.Run("standalone-v6", func(t *testing.T) {
		h := newHarness(v6Addr, 1000, nil)
		if err := writeInjectionPayload(h.sender, h.stream, header, fake, offset, length, cut, config.TCPHintRandFlow|config.TCPHintRace, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		wantEvents := slices.Concat([]string{"write"}, injectEvents, []string{"write"})
		if !slices.Equal(h.events, wantEvents) {
			t.Fatalf("events = %v, want %v", h.events, wantEvents)
		}
		checkSNIChunks(t, 1000, h.backend.magicCalls, h.tracksSeq)
		if len(h.writes) != 2 || !bytes.Equal(h.writes[0], header[:offset]) || !bytes.Equal(h.writes[1], wantTail) {
			t.Fatalf("unexpected socket writes: got %d writes", len(h.writes))
		}
		if h.tracksSeq && h.info.Seq() != 1000+uint32(len(header)) {
			t.Fatalf("final seq = %d, want %d", h.info.Seq(), 1000+uint32(len(header)))
		}
	})

	// 2. rand-flow + tcp-frag on IPv6: tcp-frag splits the socket prefix ([:1], [1:4], [4:offset]);
	// injected SNI chunks remain identical (1B x 2 copies), and tail stays fakeSNI + real suffix.
	t.Run("frag-v6", func(t *testing.T) {
		h := newHarness(v6Addr, 2000, nil)
		if err := writeInjectionPayload(h.sender, h.stream, header, fake, offset, length, cut, config.TCPHintRandFlow|config.TCPHintFrag|config.TCPHintRace, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		wantEvents := slices.Concat([]string{"write", "write", "write"}, injectEvents, []string{"write"})
		if !slices.Equal(h.events, wantEvents) {
			t.Fatalf("events = %v, want %v", h.events, wantEvents)
		}
		checkSNIChunks(t, 2000, h.backend.magicCalls, h.tracksSeq)
		wantWrites := [][]byte{header[:1], header[1:4], header[4:offset], wantTail}
		if len(h.writes) != len(wantWrites) {
			t.Fatalf("len(writes) = %d, want %d", len(h.writes), len(wantWrites))
		}
		for i := range wantWrites {
			if !bytes.Equal(h.writes[i], wantWrites[i]) {
				t.Fatalf("write[%d] len = %d, want %d", i, len(h.writes[i]), len(wantWrites[i]))
			}
		}
	})

	// 3. rand-flow + reverse on IPv6: SNI chunks injected in reverse order (1B x 2 copies) before socket writes.
	t.Run("reverse-v6", func(t *testing.T) {
		h := newHarness(v6Addr, 3000, nil)
		if err := writeInjectionPayload(h.sender, h.stream, header, fake, offset, length, cut, config.TCPHintRandFlow|config.TCPHintReverse|config.TCPHintRace, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		wantEvents := slices.Concat(injectEvents, []string{"write", "write"})
		if !slices.Equal(h.events, wantEvents) {
			t.Fatalf("events = %v, want %v", h.events, wantEvents)
		}
		if len(h.backend.magicCalls) != len(wantSNI) {
			t.Fatalf("len(magicCalls) = %d, want %d", len(h.backend.magicCalls), len(wantSNI))
		}
		for i := range wantSNI {
			ri := len(wantSNI) - 1 - i
			c := h.backend.magicCalls[i]
			if !bytes.Equal(c.payload, wantSNI[ri]) {
				t.Fatalf("rev magic[%d] mismatch", i)
			}
			if c.count != randFlowCopyCount {
				t.Fatalf("rev magic[%d] count = %d, want %d", i, c.count, randFlowCopyCount)
			}
			if h.tracksSeq && c.seq != 3000+wantSNISeqs[ri] {
				t.Fatalf("rev magic[%d] seq = %d, want %d", i, c.seq, 3000+wantSNISeqs[ri])
			}
		}
		if len(h.writes) != 2 || !bytes.Equal(h.writes[0], header[:offset]) || !bytes.Equal(h.writes[1], wantTail) {
			t.Fatalf("unexpected reverse socket writes")
		}
	})

	// 4. rand-flow + ttl on IPv6: pre-fake and mid-fake carry TCPHintTTL without TCPHintRandFlow;
	// injected SNI chunks carry TCPHintRandFlow (2 copies) without TCPHintTTL.
	t.Run("ttl-combo-v6", func(t *testing.T) {
		h := newHarness(v6Addr, 4000, func(c magicSendCall) string {
			if c.hint&config.TCPHintTTL != 0 {
				return "fake-ttl"
			}
			return "real-rf"
		})
		if err := writeInjectionPayload(h.sender, h.stream, header, fake, offset, length, cut, config.TCPHintRandFlow|config.TCPHintTTL|config.TCPHintRace, 3, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		wantEvents := slices.Concat([]string{"fake-ttl", "write"}, slices.Repeat([]string{"real-rf"}, length), []string{"fake-ttl", "write"})
		if !slices.Equal(h.events, wantEvents) {
			t.Fatalf("events = %v, want %v", h.events, wantEvents)
		}
		for i, c := range h.backend.magicCalls {
			if i == 0 || i == 17 {
				if c.hint&config.TCPHintTTL == 0 || c.hint&config.TCPHintRandFlow != 0 {
					t.Fatalf("call[%d] hint = %#x, want TTL without RandFlow", i, c.hint)
				}
			} else {
				if c.hint&config.TCPHintRandFlow == 0 || c.hint&config.TCPHintTTL != 0 {
					t.Fatalf("call[%d] hint = %#x, want RandFlow without TTL", i, c.hint)
				}
				if c.count != randFlowCopyCount {
					t.Fatalf("call[%d] count = %d, want %d", i, c.count, randFlowCopyCount)
				}
			}
		}
		if len(h.writes) != 2 || !bytes.Equal(h.writes[0], header[:offset]) || !bytes.Equal(h.writes[1], wantTail) {
			t.Fatalf("unexpected socket writes")
		}
	})

	// 5. rand-flow on IPv4: skips rand-flow cleanly, writes real bytes on socket.
	t.Run("ipv4-fallback", func(t *testing.T) {
		h := newHarness(v4Addr, 5000, nil)
		if err := writeInjectionPayload(h.sender, h.stream, header, fake, offset, length, cut, config.TCPHintRandFlow|config.TCPHintRace, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		if len(h.backend.magicCalls) != 0 {
			t.Fatalf("expected no injected calls on IPv4 rand-flow, got %d", len(h.backend.magicCalls))
		}
		if len(h.writes) != 2 || !bytes.Equal(h.writes[0], header[:cut]) || !bytes.Equal(h.writes[1], header[cut:]) {
			t.Fatalf("expected real bytes on IPv4 socket")
		}
	})

	// 6. rand-flow without SNI/Host (length == 0): falls back to splitting at cut into 2 chunks (2 copies each).
	t.Run("no-sni-fallback-v6", func(t *testing.T) {
		h := newHarness(v6Addr, 6000, nil)
		if err := writeInjectionPayload(h.sender, h.stream, header, fake, 0, 0, cut, config.TCPHintRandFlow|config.TCPHintRace, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		wantEvents := []string{"inject", "write", "inject", "write"}
		if !slices.Equal(h.events, wantEvents) {
			t.Fatalf("events = %v, want %v", h.events, wantEvents)
		}
		if len(h.backend.magicCalls) != 2 ||
			!bytes.Equal(h.backend.magicCalls[0].payload, header[:cut]) ||
			!bytes.Equal(h.backend.magicCalls[1].payload, header[cut:]) {
			t.Fatalf("unexpected fallback real chunks: got %d calls", len(h.backend.magicCalls))
		}
		if h.backend.magicCalls[0].count != randFlowCopyCount || h.backend.magicCalls[1].count != randFlowCopyCount {
			t.Fatalf("unexpected fallback copy counts: [%d, %d]", h.backend.magicCalls[0].count, h.backend.magicCalls[1].count)
		}
		if h.tracksSeq && (h.backend.magicCalls[0].seq != 6000 || h.backend.magicCalls[1].seq != 6000+uint32(cut)) {
			t.Fatalf("unexpected fallback real seqs: [%d, %d]", h.backend.magicCalls[0].seq, h.backend.magicCalls[1].seq)
		}
		if len(h.writes) != 2 || !bytes.Equal(h.writes[0], fake[:cut]) || !bytes.Equal(h.writes[1], fake[cut:]) {
			t.Fatalf("unexpected fallback socket fake writes")
		}
	})

	// 7. rand-flow without TCPHintRace sleeps 10ms after each injected SNI packet.
	t.Run("per-packet-sleep-v6", func(t *testing.T) {
		h := newHarness(v6Addr, 7000, nil)
		start := time.Now()
		if err := writeInjectionPayload(h.sender, h.stream, header, fake, offset, 3, cut, config.TCPHintRandFlow, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		elapsed := time.Since(start)
		if len(h.backend.magicCalls) != 3 {
			t.Fatalf("len(magicCalls) = %d, want 3", len(h.backend.magicCalls))
		}
		if elapsed < 25*time.Millisecond {
			t.Fatalf("elapsed = %v, want >= 25ms for 3 SNI packets spaced by 10ms", elapsed)
		}
	})
}

func TestWriteInjectionPayloadOtherHints(t *testing.T) {
	header := make([]byte, 200)
	for i := range header {
		header[i] = byte('a' + (i % 26))
	}
	const (
		offset = 60
		length = 16
		cut    = 68
	)
	fake := bytes.Repeat([]byte("F"), len(header))

	t.Run("df-ttl", func(t *testing.T) {
		var writes [][]byte
		var events []string
		stream := &recordingConn{onWrite: func(p []byte) {
			writes = append(writes, bytes.Clone(p))
			events = append(events, "write")
		}}
		backend := &recordingBackend{
			stubBackend: stubBackend{injection: true},
			onCall:      func(magicSendCall) { events = append(events, "fake") },
		}
		info := &packet.ConnectionInfo{}
		info.SetSeq(1000)
		tracksSeq := info.Seq() == 1000

		if err := writeInjectionPayload(packet.NewBackendSender(backend, info), stream, header, fake, offset, length, cut, config.TCPHintDF|config.TCPHintTTL|config.TCPHintRace, 3, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		if !slices.Equal(events, []string{"fake", "write"}) {
			t.Fatalf("events = %v, want [fake write]", events)
		}
		if len(backend.magicCalls) != 1 || backend.magicCalls[0].count != 2 || !bytes.Equal(backend.magicCalls[0].payload, fake) {
			t.Fatalf("unexpected df-ttl fake calls: %d", len(backend.magicCalls))
		}
		if len(writes) != 1 || !bytes.Equal(writes[0], header) {
			t.Fatalf("unexpected df-ttl socket writes: got %d", len(writes))
		}
		if tracksSeq && info.Seq() != 1000+uint32(len(header)) {
			t.Fatalf("final seq = %d, want %d", info.Seq(), 1000+uint32(len(header)))
		}
	})

	t.Run("frag-ttl", func(t *testing.T) {
		var writes [][]byte
		var events []string
		stream := &recordingConn{onWrite: func(p []byte) {
			writes = append(writes, bytes.Clone(p))
			events = append(events, "write")
		}}
		backend := &recordingBackend{
			stubBackend: stubBackend{injection: true},
			onCall:      func(magicSendCall) { events = append(events, "fake") },
		}
		info := &packet.ConnectionInfo{}
		info.SetSeq(2000)
		tracksSeq := info.Seq() == 2000

		if err := writeInjectionPayload(packet.NewBackendSender(backend, info), stream, header, fake, offset, length, cut, config.TCPHintFrag|config.TCPHintTTL|config.TCPHintRace, 3, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		wantEvents := []string{"fake", "write", "write", "write", "fake", "write"}
		if !slices.Equal(events, wantEvents) {
			t.Fatalf("events = %v, want %v", events, wantEvents)
		}
		wantWrites := [][]byte{header[:1], header[1:4], header[4:cut], header[cut:]}
		if len(writes) != len(wantWrites) {
			t.Fatalf("len(writes) = %d, want %d", len(writes), len(wantWrites))
		}
		for i := range wantWrites {
			if !bytes.Equal(writes[i], wantWrites[i]) {
				t.Fatalf("write[%d] mismatch", i)
			}
		}
		if tracksSeq && info.Seq() != 2000+uint32(len(header)) {
			t.Fatalf("final seq = %d, want %d", info.Seq(), 2000+uint32(len(header)))
		}
	})

	t.Run("reverse", func(t *testing.T) {
		var writes [][]byte
		var events []string
		stream := &recordingConn{onWrite: func(p []byte) {
			writes = append(writes, bytes.Clone(p))
			events = append(events, "write")
		}}
		backend := &recordingBackend{
			stubBackend: stubBackend{injection: true},
			onCall:      func(magicSendCall) { events = append(events, "inject") },
		}
		info := &packet.ConnectionInfo{}
		info.SetSeq(3000)
		tracksSeq := info.Seq() == 3000

		if err := writeInjectionPayload(packet.NewBackendSender(backend, info), stream, header, fake, offset, length, cut, config.TCPHintReverse|config.TCPHintRace, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		if !slices.Equal(events, []string{"inject", "write", "write"}) {
			t.Fatalf("events = %v, want [inject write write]", events)
		}
		if len(backend.magicCalls) != 1 || backend.magicCalls[0].hint != config.TCPHintNone || !bytes.Equal(backend.magicCalls[0].payload, header[cut:]) {
			t.Fatalf("unexpected reverse inject call")
		}
		if tracksSeq && backend.magicCalls[0].seq != 3000+uint32(cut) {
			t.Fatalf("reverse inject seq = %d, want %d", backend.magicCalls[0].seq, 3000+uint32(cut))
		}
		if len(writes) != 2 || !bytes.Equal(writes[0], header[:cut]) || !bytes.Equal(writes[1], fake[cut:]) {
			t.Fatalf("unexpected reverse socket writes")
		}
		if tracksSeq && info.Seq() != 3000+uint32(len(header)) {
			t.Fatalf("final seq = %d, want %d", info.Seq(), 3000+uint32(len(header)))
		}
	})

	t.Run("sat-ttl", func(t *testing.T) {
		var writes [][]byte
		var events []string
		stream := &recordingConn{onWrite: func(p []byte) {
			writes = append(writes, bytes.Clone(p))
			events = append(events, "write")
		}}
		backend := &recordingBackend{
			stubBackend: stubBackend{injection: true},
			onCall:      func(magicSendCall) { events = append(events, "fake") },
		}
		info := &packet.ConnectionInfo{}
		info.SetSeq(4000)

		if err := writeInjectionPayload(packet.NewBackendSender(backend, info), stream, header, fake, offset, length, cut, config.TCPHintSAT|config.TCPHintTTL|config.TCPHintRace, 3, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		wantEvents := []string{"fake", "write", "fake", "write", "fake"}
		if !slices.Equal(events, wantEvents) {
			t.Fatalf("events = %v, want %v", events, wantEvents)
		}
		if len(backend.magicCalls) != 3 || backend.magicCalls[2].count != 2 || len(backend.magicCalls[2].payload) != len(fake) {
			t.Fatalf("unexpected sat-ttl fake calls")
		}
		if len(writes) != 2 || !bytes.Equal(writes[0], header[:cut]) || !bytes.Equal(writes[1], header[cut:]) {
			t.Fatalf("unexpected sat-ttl socket writes")
		}
	})
}
