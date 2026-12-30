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

type remoteAddrConn struct {
	recordingConn
	remote net.Addr
}

func (c *remoteAddrConn) RemoteAddr() net.Addr { return c.remote }

func TestWriteInjectionPayloadRandFlow(t *testing.T) {
	header := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	offset := bytes.Index(header, []byte("example.com"))
	length := len("example.com")
	cut := offset + length/2
	fake := bytes.Repeat([]byte("F"), len(header))
	v6Addr := &net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 443}
	v4Addr := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 443}

	// 1. Standalone rand-flow on IPv6: inject real [0:cut], [cut:], then socket write fake [0:cut], [cut:].
	t.Run("standalone-v6", func(t *testing.T) {
		var writes [][]byte
		stream := &remoteAddrConn{
			recordingConn: recordingConn{onWrite: func(p []byte) { writes = append(writes, bytes.Clone(p)) }},
			remote:        v6Addr,
		}
		backend := &recordingBackend{stubBackend: stubBackend{injection: true}}
		info := &packet.ConnectionInfo{}
		info.SetSeq(1000)
		tracksSeq := info.Seq() == 1000

		if err := writeInjectionPayload(packet.NewBackendSender(backend, info), stream, header, fake, offset, cut, config.TCPHintRandFlow|config.TCPHintRace, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		if len(backend.magicCalls) != 2 || !bytes.Equal(backend.magicCalls[0].payload, header[:cut]) || !bytes.Equal(backend.magicCalls[1].payload, header[cut:]) {
			t.Fatalf("unexpected injected real segments: %+v", backend.magicCalls)
		}
		if tracksSeq && (backend.magicCalls[0].seq != 1000 || backend.magicCalls[1].seq != 1000+uint32(cut)) {
			t.Fatalf("unexpected injected seqs: [%d, %d]", backend.magicCalls[0].seq, backend.magicCalls[1].seq)
		}
		if len(writes) != 2 || !bytes.Equal(writes[0], fake[:cut]) || !bytes.Equal(writes[1], fake[cut:]) {
			t.Fatalf("unexpected socket fake writes: %q", writes)
		}
		if tracksSeq && info.Seq() != 1000+uint32(len(header)) {
			t.Fatalf("final seq = %d, want %d", info.Seq(), 1000+uint32(len(header)))
		}
	})

	// 2. rand-flow + tcp-frag on IPv6: 4 matching segments on both injected real and socket fake.
	t.Run("frag-v6", func(t *testing.T) {
		var writes [][]byte
		stream := &remoteAddrConn{
			recordingConn: recordingConn{onWrite: func(p []byte) { writes = append(writes, bytes.Clone(p)) }},
			remote:        v6Addr,
		}
		backend := &recordingBackend{stubBackend: stubBackend{injection: true}}
		info := &packet.ConnectionInfo{}
		info.SetSeq(2000)

		if err := writeInjectionPayload(packet.NewBackendSender(backend, info), stream, header, fake, offset, cut, config.TCPHintRandFlow|config.TCPHintFrag|config.TCPHintRace, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		wantReal := [][]byte{header[:1], header[1:4], header[4:cut], header[cut:]}
		wantFake := [][]byte{fake[:1], fake[1:4], fake[4:cut], fake[cut:]}
		if len(backend.magicCalls) != len(wantReal) || len(writes) != len(wantFake) {
			t.Fatalf("len(magic)=%d len(writes)=%d, want %d", len(backend.magicCalls), len(writes), len(wantReal))
		}
		for i := range wantReal {
			if !bytes.Equal(backend.magicCalls[i].payload, wantReal[i]) {
				t.Fatalf("magic[%d] = %q, want %q", i, backend.magicCalls[i].payload, wantReal[i])
			}
			if !bytes.Equal(writes[i], wantFake[i]) {
				t.Fatalf("write[%d] = %q, want %q", i, writes[i], wantFake[i])
			}
		}
	})

	// 3. rand-flow + reverse on IPv6: tail span injected FIRST at initSeq+cut, then prefix span at initSeq.
	t.Run("reverse-v6", func(t *testing.T) {
		var writes [][]byte
		stream := &remoteAddrConn{
			recordingConn: recordingConn{onWrite: func(p []byte) { writes = append(writes, bytes.Clone(p)) }},
			remote:        v6Addr,
		}
		backend := &recordingBackend{stubBackend: stubBackend{injection: true}}
		info := &packet.ConnectionInfo{}
		info.SetSeq(3000)
		tracksSeq := info.Seq() == 3000

		if err := writeInjectionPayload(packet.NewBackendSender(backend, info), stream, header, fake, offset, cut, config.TCPHintRandFlow|config.TCPHintReverse|config.TCPHintRace, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		if len(backend.magicCalls) != 2 || !bytes.Equal(backend.magicCalls[0].payload, header[cut:]) || !bytes.Equal(backend.magicCalls[1].payload, header[:cut]) {
			t.Fatalf("unexpected reverse injected segments: %+v", backend.magicCalls)
		}
		if tracksSeq && (backend.magicCalls[0].seq != 3000+uint32(cut) || backend.magicCalls[1].seq != 3000) {
			t.Fatalf("unexpected reverse injected seqs: [%d, %d]", backend.magicCalls[0].seq, backend.magicCalls[1].seq)
		}
		if len(writes) != 2 || !bytes.Equal(writes[0], fake[:cut]) || !bytes.Equal(writes[1], fake[cut:]) {
			t.Fatalf("unexpected reverse socket fake writes: %q", writes)
		}
	})

	// 4. rand-flow + ttl on IPv6: fake packets keep SYN flow (no TCPHintRandFlow), real segments carry TCPHintRandFlow (no TCPHintTTL).
	t.Run("ttl-combo-v6", func(t *testing.T) {
		var writes [][]byte
		stream := &remoteAddrConn{
			recordingConn: recordingConn{onWrite: func(p []byte) { writes = append(writes, bytes.Clone(p)) }},
			remote:        v6Addr,
		}
		backend := &recordingBackend{stubBackend: stubBackend{injection: true}}
		info := &packet.ConnectionInfo{}
		info.SetSeq(4000)

		if err := writeInjectionPayload(packet.NewBackendSender(backend, info), stream, header, fake, offset, cut, config.TCPHintRandFlow|config.TCPHintTTL|config.TCPHintRace, 3, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		// Order: pre-fake (TTL), real[:cut] (RandFlow), real[cut:] (RandFlow), mid-fake (TTL).
		if len(backend.magicCalls) != 4 {
			t.Fatalf("len(magicCalls) = %d, want 4", len(backend.magicCalls))
		}
		if backend.magicCalls[0].hint&config.TCPHintTTL == 0 || backend.magicCalls[0].hint&config.TCPHintRandFlow != 0 {
			t.Fatalf("pre-fake hint = %#x, want TTL without RandFlow", backend.magicCalls[0].hint)
		}
		if backend.magicCalls[1].hint&config.TCPHintRandFlow == 0 || backend.magicCalls[1].hint&config.TCPHintTTL != 0 {
			t.Fatalf("real[0] hint = %#x, want RandFlow without TTL", backend.magicCalls[1].hint)
		}
		if backend.magicCalls[2].hint&config.TCPHintRandFlow == 0 || backend.magicCalls[2].hint&config.TCPHintTTL != 0 {
			t.Fatalf("real[1] hint = %#x, want RandFlow without TTL", backend.magicCalls[2].hint)
		}
		if backend.magicCalls[3].hint&config.TCPHintTTL == 0 || backend.magicCalls[3].hint&config.TCPHintRandFlow != 0 {
			t.Fatalf("mid-fake hint = %#x, want TTL without RandFlow", backend.magicCalls[3].hint)
		}
		if len(writes) != 2 || !bytes.Equal(writes[0], fake[:cut]) || !bytes.Equal(writes[1], fake[cut:]) {
			t.Fatalf("unexpected socket fake writes: %q", writes)
		}
	})

	// 5. rand-flow on IPv4: skips rand-flow cleanly, writes real bytes on socket.
	t.Run("ipv4-fallback", func(t *testing.T) {
		var writes [][]byte
		stream := &remoteAddrConn{
			recordingConn: recordingConn{onWrite: func(p []byte) { writes = append(writes, bytes.Clone(p)) }},
			remote:        v4Addr,
		}
		backend := &recordingBackend{stubBackend: stubBackend{injection: true}}
		info := &packet.ConnectionInfo{}
		info.SetSeq(5000)

		if err := writeInjectionPayload(packet.NewBackendSender(backend, info), stream, header, fake, offset, cut, config.TCPHintRandFlow|config.TCPHintRace, 64, 0); err != nil {
			t.Fatalf("writeInjectionPayload: %v", err)
		}
		if len(backend.magicCalls) != 0 {
			t.Fatalf("expected no injected calls on IPv4 rand-flow, got %d", len(backend.magicCalls))
		}
		if len(writes) != 2 || !bytes.Equal(writes[0], header[:cut]) || !bytes.Equal(writes[1], header[cut:]) {
			t.Fatalf("expected real bytes on IPv4 socket, got %q", writes)
		}
	})
}
