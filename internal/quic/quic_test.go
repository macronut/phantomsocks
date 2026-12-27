package quic

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/socks5"
)

func TestPendingFlushNonInitial(t *testing.T) {
	p := Pending{packets: []pendingPacket{{pn: 2, data: []byte{2}}, {pn: 1, data: []byte{1}}}}
	payload := []byte{3}
	got, waiting, err := p.Accumulate(payload, time.Now())
	payload[0] = 4
	if err != nil || waiting || len(got) != 3 || !bytes.Equal(bytes.Join(got, nil), []byte{1, 2, 3}) {
		t.Fatalf("flush = %v, waiting %v, err %v", got, waiting, err)
	}
}

func TestQUICVarint(t *testing.T) {
	for _, tt := range []struct {
		value uint64
		wire  []byte
	}{
		{0, []byte{0}}, {63, []byte{63}}, {64, []byte{0x40, 0x40}},
		{16383, []byte{0x7f, 0xff}}, {16384, []byte{0x80, 0, 0x40, 0}},
		{1073741823, []byte{0xbf, 0xff, 0xff, 0xff}},
		{1073741824, []byte{0xc0, 0, 0, 0, 0x40, 0, 0, 0}},
		{(1 << 62) - 1, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
	} {
		if got := AppendVarint(nil, tt.value); !bytes.Equal(got, tt.wire) {
			t.Fatalf("encode %d: %x", tt.value, got)
		}
		value, n, err := ParseVarint(tt.wire)
		if err != nil || value != tt.value || n != len(tt.wire) {
			t.Fatalf("decode %x: %d %d %v", tt.wire, value, n, err)
		}
		for n := 0; n < len(tt.wire); n++ {
			if _, _, err := ParseVarint(tt.wire[:n]); err == nil {
				t.Fatalf("accepted truncated varint %x", tt.wire[:n])
			}
		}
	}
}

func TestQUICCryptoReassembly(t *testing.T) {
	var stream []byte
	var covered []bool
	for _, frame := range [][]byte{{6, 3, 3, 'd', 'e', 'f'}, {6, 0, 3, 'a', 'b', 'c'}, {6, 2, 2, 'c', 'd'}} {
		if err := mergeInitialCryptoFrames(frame, &stream, &covered); err != nil {
			t.Fatal(err)
		}
	}
	if string(contiguousCryptoStream(stream, covered)) != "abcdef" {
		t.Fatalf("bad reassembly: %q", stream)
	}
	for _, frame := range [][]byte{{6, 2, 1, 'X'}, {6, 0, 3, 'a'}, {6, 0}} {
		if err := mergeInitialCryptoFrames(frame, &stream, &covered); err == nil {
			t.Fatalf("accepted invalid CRYPTO frame: %x", frame)
		}
	}
	var gap []byte
	var gapCovered []bool
	if err := mergeInitialCryptoFrames([]byte{6, 3, 1, 'x'}, &gap, &gapCovered); err != nil {
		t.Fatal(err)
	}
	if len(contiguousCryptoStream(gap, gapCovered)) != 0 {
		t.Fatal("exposed data beyond a gap")
	}
}

func TestQUICInitialEncryption(t *testing.T) {
	for _, version := range []uint32{Version1, Version2, VersionDraft29} {
		t.Run(fmt.Sprintf("%x", version), func(t *testing.T) {
			dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			key, iv, hp, ok := clientInitialSecrets(version, dcid)
			if !ok {
				t.Fatal("unsupported version")
			}
			plaintext := append([]byte{6, 0, 3, 'a', 'b', 'c'}, make([]byte, 32)...)
			packet, err := encryptInitial(version, dcid, nil, nil, 42, plaintext, key, iv, hp)
			if err != nil {
				t.Fatal(err)
			}
			got, pn, err := decryptInitial(packet, key, iv, hp)
			if err != nil || pn != 42 || !bytes.Equal(got, plaintext) {
				t.Fatalf("decrypt: pn=%d, err=%v, data=%x", pn, err, got)
			}
			for n := range packet {
				if _, err := parseInitialPacket(packet[:n]); err == nil {
					t.Fatalf("accepted truncated packet at %d", n)
				}
			}
			packet[len(packet)-1] ^= 1
			if _, _, err := decryptInitial(packet, key, iv, hp); err == nil {
				t.Fatal("accepted tampered ciphertext")
			}
		})
	}
}

func FuzzQUICInitialPacket(f *testing.F) {
	f.Add([]byte{0xc0, 0, 0, 0, 1, 0, 0, 0, 1, 0})
	f.Add([]byte{})
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		packet, err := parseInitialPacket(data)
		if err == nil && (packet.pnOffset > packet.packetLen || packet.packetLen > len(data)) {
			t.Fatal("invalid packet bounds")
		}
	})
}

func buildTestTLSClientHello(sni string, paddingLen int) []byte {
	var sniExt []byte
	if sni != "" {
		nameLen := len(sni)
		listLen := 1 + 2 + nameLen
		sniExt = make([]byte, 4+2+listLen)
		binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
		binary.BigEndian.PutUint16(sniExt[2:4], uint16(2+listLen))
		binary.BigEndian.PutUint16(sniExt[4:6], uint16(listLen))
		sniExt[6] = 0x00
		binary.BigEndian.PutUint16(sniExt[7:9], uint16(nameLen))
		copy(sniExt[9:], sni)
	}

	var padExt []byte
	if paddingLen > 0 {
		padExt = make([]byte, 4+paddingLen)
		binary.BigEndian.PutUint16(padExt[0:2], 0x0015)
		binary.BigEndian.PutUint16(padExt[2:4], uint16(paddingLen))
	}

	exts := append(padExt, sniExt...)

	body := make([]byte, 0, 64+len(exts))
	body = append(body, 0x03, 0x03)             // legacy_version
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // legacy_session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher_suites
	body = append(body, 0x01, 0x00)             // compression_methods
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(exts)))
	body = append(body, extLen...)
	body = append(body, exts...)

	hello := make([]byte, 4+len(body))
	hello[0] = 0x01 // ClientHello
	hello[1] = byte(len(body) >> 16)
	hello[2] = byte(len(body) >> 8)
	hello[3] = byte(len(body))
	copy(hello[4:], body)
	return hello
}

func buildTestQUICInitial(t *testing.T, version uint32, dcid []byte, pn, cryptoOffset uint64, cryptoData []byte) []byte {
	t.Helper()
	key, iv, hp, ok := clientInitialSecrets(version, dcid)
	if !ok {
		t.Fatalf("unsupported version %x", version)
	}
	frame := buildCryptoFrame(cryptoOffset, cryptoData)
	pkt := &initialParse{
		version: version,
		dcid:    dcid,
		scid:    []byte{9, 8, 7, 6},
	}
	datagram, err := encryptPaddedInitial(pkt, pn, packetNumberLen(pn), frame, key, iv, hp, 0)
	if err != nil {
		t.Fatalf("encryptPaddedInitial: %v", err)
	}
	return datagram
}

type recordedUDPWrite struct {
	ttl  int
	data []byte
}

type mockTTLConn struct {
	writes []recordedUDPWrite
}

func (c *mockTTLConn) Read(b []byte) (int, error) { return 0, nil }
func (c *mockTTLConn) Close() error               { return nil }
func (c *mockTTLConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (c *mockTTLConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}
func (c *mockTTLConn) SetDeadline(time.Time) error      { return nil }
func (c *mockTTLConn) SetReadDeadline(time.Time) error  { return nil }
func (c *mockTTLConn) SetWriteDeadline(time.Time) error { return nil }

func (c *mockTTLConn) Write(b []byte) (int, error) {
	c.writes = append(c.writes, recordedUDPWrite{ttl: 0, data: append([]byte(nil), b...)})
	return len(b), nil
}

func (c *mockTTLConn) WriteWithTTL(datagrams [][]byte, ttl int) error {
	for _, d := range datagrams {
		c.writes = append(c.writes, recordedUDPWrite{ttl: ttl, data: append([]byte(nil), d...)})
	}
	return nil
}

type bufferConn struct {
	written bytes.Buffer
}

func (c *bufferConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *bufferConn) Write(b []byte) (int, error)      { return c.written.Write(b) }
func (c *bufferConn) Close() error                     { return nil }
func (c *bufferConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *bufferConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *bufferConn) SetDeadline(time.Time) error      { return nil }
func (c *bufferConn) SetReadDeadline(time.Time) error  { return nil }
func (c *bufferConn) SetWriteDeadline(time.Time) error { return nil }

func collectSNIAndPNs(t *testing.T, datagrams [][]byte) (string, []uint64) {
	t.Helper()
	var collector Collector
	var pns []uint64
	var sni string
	for _, d := range datagrams {
		gotSNI, pn, err := collector.Add(d)
		if err != nil {
			t.Fatalf("collector.Add failed: %v", err)
		}
		pns = append(pns, pn)
		if gotSNI != "" {
			sni = gotSNI
		}
	}
	return sni, pns
}

func assertRandomizedSNI(t *testing.T, orig, fake string) {
	t.Helper()
	if len(fake) != len(orig) {
		t.Fatalf("fake SNI length %d != orig %d (%q vs %q)", len(fake), len(orig), fake, orig)
	}
	if fake == orig {
		t.Fatalf("fake SNI %q unexpectedly equal to original", fake)
	}
	for i := 0; i < len(orig); i++ {
		if orig[i] == '.' {
			if fake[i] != '.' {
				t.Fatalf("dot mismatch at %d: orig=%q fake=%q", i, orig, fake)
			}
		} else if !strings.ContainsRune(netutil.DomainBytes, rune(fake[i])) {
			t.Fatalf("invalid char %q at %d in fake SNI %q", fake[i], i, fake)
		}
	}
}

func TestQUICInitialTTLFragmented(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	origSNI := "www.example.com"
	hello := buildTestTLSClientHello(origSNI, 0)
	initial := buildTestQUICInitial(t, Version1, dcid, 0, 0, hello)

	conn := &mockTTLConn{}
	opts := WriteOptions{FakeTTL: 3}
	rewriter := &InitialRewriter{}
	if err := WriteInitialDatagrams(conn, [][]byte{initial}, opts, rewriter); err != nil {
		t.Fatalf("WriteInitialDatagrams: %v", err)
	}

	if len(conn.writes) != 4 {
		t.Fatalf("expected 4 packets (2 fake + 2 real), got %d", len(conn.writes))
	}
	fakePackets := [][]byte{conn.writes[0].data, conn.writes[1].data}
	realPackets := [][]byte{conn.writes[2].data, conn.writes[3].data}

	for i := range 2 {
		if conn.writes[i].ttl != 3 {
			t.Fatalf("fake packet %d ttl=%d, want 3", i, conn.writes[i].ttl)
		}
		if conn.writes[i+2].ttl != 0 {
			t.Fatalf("real packet %d ttl=%d, want 0 (default)", i, conn.writes[i+2].ttl)
		}
		if len(fakePackets[i]) != len(realPackets[i]) {
			t.Fatalf("fragment %d size mismatch: fake=%d real=%d", i, len(fakePackets[i]), len(realPackets[i]))
		}
		if len(fakePackets[i]) < MinimumInitialDatagramSize || len(fakePackets[i]) > 1220 {
			t.Fatalf("fragment %d size=%d out of expected range [%d, 1220]", i, len(fakePackets[i]), MinimumInitialDatagramSize)
		}
	}

	fakeSNI, fakePNs := collectSNIAndPNs(t, fakePackets)
	realSNI, realPNs := collectSNIAndPNs(t, realPackets)

	if realSNI != origSNI {
		t.Fatalf("real SNI=%q, want %q", realSNI, origSNI)
	}
	assertRandomizedSNI(t, origSNI, fakeSNI)
	if len(fakePNs) != 2 || fakePNs[0] != 0 || fakePNs[1] != 1 {
		t.Fatalf("fake PNs=%v, want [0 1]", fakePNs)
	}
	if len(realPNs) != 2 || realPNs[0] != 0 || realPNs[1] != 1 {
		t.Fatalf("real PNs=%v, want [0 1]", realPNs)
	}
}

func TestQUICInitialTTLMultiPacketClientHello(t *testing.T) {
	dcid := []byte{11, 12, 13, 14, 15, 16, 17, 18}
	origSNI := "sub.example.org"
	// Place SNI near the end so the client's own split separates it into the second Initial packet.
	hello := buildTestTLSClientHello(origSNI, 1200)
	splitAt := 1100
	pkt0 := buildTestQUICInitial(t, Version1, dcid, 0, 0, hello[:splitAt])
	pkt1 := buildTestQUICInitial(t, Version1, dcid, 1, uint64(splitAt), hello[splitAt:])

	conn := &mockTTLConn{}
	opts := WriteOptions{FakeTTL: 4}
	rewriter := &InitialRewriter{}
	if err := WriteInitialDatagrams(conn, [][]byte{pkt0, pkt1}, opts, rewriter); err != nil {
		t.Fatalf("WriteInitialDatagrams: %v", err)
	}

	if len(conn.writes) != 4 {
		t.Fatalf("expected 4 packets (2 fake + 2 real), got %d", len(conn.writes))
	}
	fakePackets := [][]byte{conn.writes[0].data, conn.writes[1].data}
	realPackets := [][]byte{conn.writes[2].data, conn.writes[3].data}

	for i := range 2 {
		if conn.writes[i].ttl != 4 {
			t.Fatalf("fake packet %d ttl=%d, want 4", i, conn.writes[i].ttl)
		}
		if conn.writes[i+2].ttl != 0 {
			t.Fatalf("real packet %d ttl=%d, want 0", i, conn.writes[i+2].ttl)
		}
		if len(fakePackets[i]) != len(realPackets[i]) {
			t.Fatalf("packet %d size mismatch: fake=%d real=%d", i, len(fakePackets[i]), len(realPackets[i]))
		}
	}

	fakeSNI, fakePNs := collectSNIAndPNs(t, fakePackets)
	realSNI, realPNs := collectSNIAndPNs(t, realPackets)

	if realSNI != origSNI {
		t.Fatalf("real SNI=%q, want %q", realSNI, origSNI)
	}
	assertRandomizedSNI(t, origSNI, fakeSNI)
	if len(fakePNs) != 2 || fakePNs[0] != 0 || fakePNs[1] != 1 {
		t.Fatalf("fake PNs=%v, want [0 1]", fakePNs)
	}
	if len(realPNs) != 2 || realPNs[0] != 0 || realPNs[1] != 1 {
		t.Fatalf("real PNs=%v, want [0 1]", realPNs)
	}
}

func TestQUICInitialTTLReverseAndGuards(t *testing.T) {
	dcid := []byte{21, 22, 23, 24, 25, 26, 27, 28}
	origSNI := "api.example.net"
	hello := buildTestTLSClientHello(origSNI, 0)
	initial := buildTestQUICInitial(t, Version1, dcid, 0, 0, hello)

	t.Run("reverse", func(t *testing.T) {
		conn := &mockTTLConn{}
		opts := WriteOptions{FakeTTL: 2, Reverse: true}
		if err := WriteDatagram(conn, initial, opts, &InitialRewriter{}); err != nil {
			t.Fatalf("WriteDatagram: %v", err)
		}
		if len(conn.writes) != 4 {
			t.Fatalf("expected 4 packets, got %d", len(conn.writes))
		}
		if conn.writes[0].ttl != 2 || conn.writes[1].ttl != 2 || conn.writes[2].ttl != 0 || conn.writes[3].ttl != 0 {
			t.Fatalf("unexpected TTL sequence: %d %d %d %d",
				conn.writes[0].ttl, conn.writes[1].ttl, conn.writes[2].ttl, conn.writes[3].ttl)
		}
		// Real packets are sent in reverse order (PN 1 then PN 0).
		_, realPNs := collectSNIAndPNs(t, [][]byte{conn.writes[2].data, conn.writes[3].data})
		if len(realPNs) != 2 || realPNs[0] != 1 || realPNs[1] != 0 {
			t.Fatalf("real PNs=%v, want [1 0]", realPNs)
		}
	})

	t.Run("zero_ttl_skips_fake", func(t *testing.T) {
		conn := &mockTTLConn{}
		if err := WriteDatagram(conn, initial, WriteOptions{}, &InitialRewriter{}); err != nil {
			t.Fatalf("WriteDatagram: %v", err)
		}
		if len(conn.writes) != 2 {
			t.Fatalf("expected only 2 real packets when TTL=0, got %d", len(conn.writes))
		}
	})

	t.Run("socks_udp_conn_skips_fake", func(t *testing.T) {
		transport := &bufferConn{}
		socksConn := socks5.NewUDPConn(transport, nil, "192.0.2.1", 443)
		if err := WriteDatagram(socksConn, initial, WriteOptions{FakeTTL: 3}, &InitialRewriter{}); err != nil {
			t.Fatalf("WriteDatagram: %v", err)
		}
		realFrags := (&InitialRewriter{}).RewriteClient(initial)
		expectedLen := 0
		for _, f := range realFrags {
			expectedLen += socksConn.HeaderLen() + len(f)
		}
		if transport.written.Len() != expectedLen {
			t.Fatalf("expected only %d real packets (%d bytes) over socksUDPConn, got %d bytes", len(realFrags), expectedLen, transport.written.Len())
		}
	})
}

func TestUDPConnTTLSetAndRestore(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srv.Close()

	// Always verify socket option get/set/restore directly on a real *net.UDPConn.
	prevTTL, err := netutil.SetUDPConnTTL(srv, 5)
	if err != nil {
		t.Fatalf("SetUDPConnTTL: %v", err)
	}
	curTTL, err := netutil.SetUDPConnTTL(srv, 3)
	if err != nil {
		t.Fatalf("SetUDPConnTTL(3): %v", err)
	}
	if curTTL != 5 {
		t.Fatalf("TTL after SetUDPConnTTL(5): got %d, want 5", curTTL)
	}
	if err := netutil.RestoreUDPConnTTL(srv, prevTTL); err != nil {
		t.Fatalf("RestoreUDPConnTTL: %v", err)
	}
	restoredTTL, err := netutil.SetUDPConnTTL(srv, prevTTL)
	if err != nil {
		t.Fatalf("verify restored TTL: %v", err)
	}
	if restoredTTL != prevTTL {
		t.Fatalf("TTL not restored: got %d, want %d", restoredTTL, prevTTL)
	}

	cli, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Skipf("DialUDP unavailable in this environment: %v", err)
	}
	defer cli.Close()

	origSNI := "real.example.com"
	dcid := []byte{31, 32, 33, 34, 35, 36, 37, 38}
	initial := buildTestQUICInitial(t, Version1, dcid, 0, 0, buildTestTLSClientHello(origSNI, 0))

	prevBefore, err := netutil.SetUDPConnTTL(cli, 5)
	if err != nil {
		t.Fatalf("SetUDPConnTTL: %v", err)
	}
	if err := netutil.RestoreUDPConnTTL(cli, prevBefore); err != nil {
		t.Fatalf("RestoreUDPConnTTL: %v", err)
	}

	if err := WriteDatagram(cli, initial, WriteOptions{FakeTTL: 3}, &InitialRewriter{}); err != nil {
		t.Fatalf("WriteDatagram on real UDPConn: %v", err)
	}

	afterTTL, err := netutil.SetUDPConnTTL(cli, prevBefore)
	if err != nil {
		t.Fatalf("check restored TTL: %v", err)
	}
	if afterTTL != prevBefore {
		t.Fatalf("TTL not restored: got %d, want %d", afterTTL, prevBefore)
	}

	srv.SetReadDeadline(time.Now().Add(time.Second))
	var received [][]byte
	buf := make([]byte, 2048)
	for i := range 4 {
		n, _, err := srv.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("ReadFromUDP #%d: %v", i, err)
		}
		received = append(received, append([]byte(nil), buf[:n]...))
	}
	fakeSNI, _ := collectSNIAndPNs(t, received[:2])
	realSNI, _ := collectSNIAndPNs(t, received[2:])
	assertRandomizedSNI(t, origSNI, fakeSNI)
	if realSNI != origSNI {
		t.Fatalf("real SNI=%q, want %q", realSNI, origSNI)
	}
}

func decryptClientInitialForTest(t *testing.T, datagram []byte, expectedPN uint64) ([]byte, uint64) {
	t.Helper()
	_, packet, _, retry, err := locateInitial(datagram)
	if err != nil || retry {
		t.Fatalf("locateInitial failed: retry=%v err=%v", retry, err)
	}
	pkt, err := parseInitialPacket(packet)
	if err != nil {
		t.Fatalf("parseInitialPacket: %v", err)
	}
	key, iv, hp, ok := clientInitialSecrets(pkt.version, pkt.dcid)
	if !ok {
		t.Fatalf("unsupported version %x", pkt.version)
	}
	plain, pn, _, err := decryptInitialWithExpected(packet, key, iv, hp, expectedPN)
	if err != nil {
		t.Fatalf("decryptInitialWithExpected: %v", err)
	}
	return plain, pn
}

func TestQUICInitialBogusCrypto(t *testing.T) {
	for _, version := range []uint32{Version1, Version2} {
		t.Run(fmt.Sprintf("%x", version), func(t *testing.T) {
			dcid := []byte{41, 42, 43, 44, 45, 46, 47, 48}
			origSNI := "bogus.example.com"
			hello := buildTestTLSClientHello(origSNI, 0)
			initial := buildTestQUICInitial(t, version, dcid, 0, 0, hello)

			conn := &mockTTLConn{}
			opts := WriteOptions{BogusCrypto: true}
			if err := WriteInitialDatagrams(conn, [][]byte{initial}, opts, nil); err != nil {
				t.Fatalf("WriteInitialDatagrams: %v", err)
			}
			if len(conn.writes) != 1 {
				t.Fatalf("expected 1 datagram without fragmentation, got %d", len(conn.writes))
			}
			got := conn.writes[0].data
			if len(got) < MinimumInitialDatagramSize {
				t.Fatalf("datagram len=%d < %d", len(got), MinimumInitialDatagramSize)
			}

			plain, pn := decryptClientInitialForTest(t, got, 0)
			if pn != 0 {
				t.Fatalf("pn=%d, want 0", pn)
			}
			// First frame must be bogus CRYPTO at high offset.
			if plain[0] != 0x06 {
				t.Fatalf("first frame type=%#x, want 0x06 (CRYPTO)", plain[0])
			}
			pos := 1
			off1, err := varintAt(plain, &pos)
			if err != nil {
				t.Fatalf("read bogus offset: %v", err)
			}
			len1, err := varintAt(plain, &pos)
			if err != nil {
				t.Fatalf("read bogus len: %v", err)
			}
			if off1 != bogusCryptoOffset || int(len1) != len(bogusCryptoPayload) {
				t.Fatalf("bogus CRYPTO frame offset=%d len=%d, want offset=%d len=%d",
					off1, len1, bogusCryptoOffset, len(bogusCryptoPayload))
			}
			pos += int(len1)

			// Second frame must be the real CRYPTO frame at offset 0 with intact ClientHello.
			if plain[pos] != 0x06 {
				t.Fatalf("second frame type=%#x, want 0x06 (CRYPTO)", plain[pos])
			}
			pos++
			off2, err := varintAt(plain, &pos)
			if err != nil {
				t.Fatalf("read real offset: %v", err)
			}
			len2, err := varintAt(plain, &pos)
			if err != nil {
				t.Fatalf("read real len: %v", err)
			}
			if off2 != 0 || !bytes.Equal(plain[pos:pos+int(len2)], hello) {
				t.Fatalf("real CRYPTO mismatch: off=%d len=%d want=%d", off2, len2, len(hello))
			}

			if sni := GetSNI(got); sni != origSNI {
				t.Fatalf("GetSNI=%q, want %q", sni, origSNI)
			}
		})
	}
}

func TestQUICInitialPrefixACK(t *testing.T) {
	dcid := []byte{51, 52, 53, 54, 55, 56, 57, 58}
	origSNI := "ack.example.com"
	hello := buildTestTLSClientHello(origSNI, 0)
	initial := buildTestQUICInitial(t, Version1, dcid, 0, 0, hello)

	t.Run("prepends_ack_before_crypto", func(t *testing.T) {
		conn := &mockTTLConn{}
		if err := WriteInitialDatagrams(conn, [][]byte{initial}, WriteOptions{PrefixACK: true}, nil); err != nil {
			t.Fatalf("WriteInitialDatagrams: %v", err)
		}
		if len(conn.writes) != 1 {
			t.Fatalf("expected 1 datagram, got %d", len(conn.writes))
		}
		got := conn.writes[0].data
		if len(got) < MinimumInitialDatagramSize {
			t.Fatalf("datagram len=%d < %d", len(got), MinimumInitialDatagramSize)
		}

		plain, pn := decryptClientInitialForTest(t, got, 0)
		if pn != 0 {
			t.Fatalf("pn=%d, want 0", pn)
		}
		if plain[0] != 0x02 {
			t.Fatalf("first frame type=%#x, want 0x02 (ACK)", plain[0])
		}
		ack, nextOff, err := parseAckFrame(plain, 1, 0x02)
		if err != nil {
			t.Fatalf("parseAckFrame: %v", err)
		}
		if len(ack.ranges) != 1 || ack.ranges[0].smallest != 0 || ack.ranges[0].largest != 0 {
			t.Fatalf("unexpected ACK ranges: %+v", ack.ranges)
		}
		if plain[nextOff] != 0x06 {
			t.Fatalf("frame after ACK type=%#x, want 0x06 (CRYPTO)", plain[nextOff])
		}
		if sni := GetSNI(got); sni != origSNI {
			t.Fatalf("GetSNI=%q, want %q", sni, origSNI)
		}
	})

	t.Run("skips_pure_ack_initial_and_existing_ack", func(t *testing.T) {
		key, iv, hp, ok := clientInitialSecrets(Version1, dcid)
		if !ok {
			t.Fatal("unsupported version")
		}
		pkt := &initialParse{version: Version1, dcid: dcid, scid: []byte{1, 2, 3, 4}}
		pureAckPlain := []byte{0x02, 0x05, 0x00, 0x00, 0x00}
		pureAckPkt, err := encryptPaddedInitial(pkt, 1, 1, pureAckPlain, key, iv, hp, 0)
		if err != nil {
			t.Fatalf("encryptPaddedInitial: %v", err)
		}
		conn := &mockTTLConn{}
		if err := WriteInitialDatagrams(conn, [][]byte{pureAckPkt}, WriteOptions{PrefixACK: true, BogusCrypto: true}, nil); err != nil {
			t.Fatalf("WriteInitialDatagrams: %v", err)
		}
		if !bytes.Equal(conn.writes[0].data, pureAckPkt) {
			t.Fatal("expected pure-ACK Initial packet without CRYPTO frame to remain unchanged")
		}

		// Packet that already has an ACK + CRYPTO frame should not get a second ACK.
		withAckPlain := append([]byte{0x02, 0x03, 0x00, 0x00, 0x00}, buildCryptoFrame(0, hello)...)
		withAckPkt, err := encryptPaddedInitial(pkt, 2, 1, withAckPlain, key, iv, hp, 0)
		if err != nil {
			t.Fatalf("encryptPaddedInitial: %v", err)
		}
		conn2 := &mockTTLConn{}
		if err := WriteInitialDatagrams(conn2, [][]byte{withAckPkt}, WriteOptions{PrefixACK: true}, nil); err != nil {
			t.Fatalf("WriteInitialDatagrams: %v", err)
		}
		if !bytes.Equal(conn2.writes[0].data, withAckPkt) {
			t.Fatal("expected Initial packet with existing ACK to remain unchanged when only PrefixACK is set")
		}
	})
}

func TestQUICInitialBogusACKWithFragAndTTL(t *testing.T) {
	dcid := []byte{61, 62, 63, 64, 65, 66, 67, 68}
	origSNI := "combo.example.net"
	hello := buildTestTLSClientHello(origSNI, 0)
	initial := buildTestQUICInitial(t, Version1, dcid, 0, 0, hello)

	conn := &mockTTLConn{}
	opts := WriteOptions{FakeTTL: 3, BogusCrypto: true, PrefixACK: true}
	rewriter := &InitialRewriter{}
	if err := WriteInitialDatagrams(conn, [][]byte{initial}, opts, rewriter); err != nil {
		t.Fatalf("WriteInitialDatagrams: %v", err)
	}
	if len(conn.writes) != 4 {
		t.Fatalf("expected 4 packets (2 fake + 2 real), got %d", len(conn.writes))
	}

	fakePackets := [][]byte{conn.writes[0].data, conn.writes[1].data}
	realPackets := [][]byte{conn.writes[2].data, conn.writes[3].data}

	for i, realPkt := range realPackets {
		plain, pn := decryptClientInitialForTest(t, realPkt, uint64(i))
		if pn != uint64(i) {
			t.Fatalf("real fragment %d pn=%d, want %d", i, pn, i)
		}
		if plain[0] != 0x02 {
			t.Fatalf("real fragment %d first frame=%#x, want 0x02 (ACK)", i, plain[0])
		}
		_, nextOff, err := parseAckFrame(plain, 1, 0x02)
		if err != nil {
			t.Fatalf("real fragment %d parseAckFrame: %v", i, err)
		}
		if plain[nextOff] != 0x06 {
			t.Fatalf("real fragment %d second frame=%#x, want 0x06 (bogus CRYPTO)", i, plain[nextOff])
		}
		pos := nextOff + 1
		bogusOff, err := varintAt(plain, &pos)
		if err != nil || bogusOff != bogusCryptoOffset {
			t.Fatalf("real fragment %d bogus offset=%d err=%v, want %d", i, bogusOff, err, bogusCryptoOffset)
		}
	}

	fakeSNI, fakePNs := collectSNIAndPNs(t, fakePackets)
	realSNI, realPNs := collectSNIAndPNs(t, realPackets)
	if realSNI != origSNI {
		t.Fatalf("real SNI=%q, want %q", realSNI, origSNI)
	}
	assertRandomizedSNI(t, origSNI, fakeSNI)
	if len(fakePNs) != 2 || fakePNs[0] != 0 || fakePNs[1] != 1 {
		t.Fatalf("fake PNs=%v, want [0 1]", fakePNs)
	}
	if len(realPNs) != 2 || realPNs[0] != 0 || realPNs[1] != 1 {
		t.Fatalf("real PNs=%v, want [0 1]", realPNs)
	}
}
