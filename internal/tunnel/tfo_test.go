//go:build tunnel

package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/macronut/phantomsocks/internal/packet"
)

type observedSYN struct {
	srcPort   uint16
	seq       uint32
	hasTFO    bool
	cookie    []byte
	payload   []byte
}

type fakeTFOServer struct {
	local4 netip.Addr
	peer4  netip.Addr
	srv6   netip.Addr
	cli6   netip.Addr
	link   *pipeLink

	mu              sync.Mutex
	supportTFO      bool
	activeCookie    []byte
	rotatedCookie   []byte // if non-empty, reject first warm attempt and hand out rotatedCookie
	rejectNoCookie  bool   // if true, reject warm TFO payload without returning a cookie
	resetOnWarmSYN  bool   // if true, reply RST+ACK(ack=syn.seq+1) to warm TFO SYN
	dropWarmSYN     bool   // if true, silently drop warm TFO SYN+data (blackhole simulation)
	peerMSS         uint16
	synAckPayload   []byte
	synAckFIN       bool
	postAcceptReply []byte

	syns        []observedSYN
	rsts        []uint32
	rstCh       chan uint32
	received    bytes.Buffer
	streamDone  chan string
	wantBytes   int
	serverSeq   uint32
	expectSeq   uint32
	established bool
	sendID      uint16
}

func newFakeTFOServer(local4, peer4, srv6, cli6 netip.Addr, link *pipeLink) *fakeTFOServer {
	return &fakeTFOServer{
		local4:       local4,
		peer4:        peer4,
		srv6:         srv6,
		cli6:         cli6,
		link:         link,
		supportTFO:   true,
		activeCookie: []byte("0123456789abcdef"),
		peerMSS:      1440,
		serverSeq:    70000,
		rstCh:        make(chan uint32, 4),
		streamDone:   make(chan string, 4),
	}
}

func (s *fakeTFOServer) run(ctx context.Context) {
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		n, err := s.link.ReadPacket(buf)
		if err != nil {
			return
		}
		inner := Decapsulate(buf[:n], s.peer4, s.local4)
		if inner == nil || len(inner) < header.IPv6MinimumSize+header.TCPMinimumSize {
			continue
		}
		if inner[6] != uint8(header.TCPProtocolNumber) {
			continue
		}
		ip := header.IPv6(inner)
		seg := header.TCP(inner[header.IPv6MinimumSize:])
		dataOff := int(seg.DataOffset())
		if dataOff < header.TCPMinimumSize || dataOff > len(seg) {
			continue
		}
		pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(seg)))
		if checksum.Checksum(seg, pseudo) != 0xFFFF {
			continue
		}

		flags := seg.Flags()
		if flags.Contains(header.TCPFlagRst) {
			seq := seg.SequenceNumber()
			s.mu.Lock()
			s.rsts = append(s.rsts, seq)
			s.mu.Unlock()
			select {
			case s.rstCh <- seq:
			default:
			}
			continue
		}

		if flags == header.TCPFlagSyn {
			s.handleSYN(seg, dataOff)
			continue
		}

		if flags.Contains(header.TCPFlagAck) {
			s.handleACK(seg, dataOff)
		}
	}
}

func (s *fakeTFOServer) handleSYN(seg header.TCP, dataOff int) {
	opts := seg[header.TCPMinimumSize:dataOff]
	cookie, hasCookie, _, tsVal, _, hasTS := parseTCPSynOptions(opts)
	hasTFO := hasCookie || hasTFOOption(opts)
	payload := bytes.Clone(seg[dataOff:])

	s.mu.Lock()
	// Deduplicate SYNx2 duplicates from the same srcPort+seq while still recording them.
	dup := false
	for _, prev := range s.syns {
		if prev.srcPort == seg.SourcePort() && prev.seq == seg.SequenceNumber() {
			dup = true
			break
		}
	}
	s.syns = append(s.syns, observedSYN{
		srcPort: seg.SourcePort(),
		seq:     seg.SequenceNumber(),
		hasTFO:  hasTFO,
		cookie:  bytes.Clone(cookie),
		payload: payload,
	})
	if dup {
		s.mu.Unlock()
		return
	}

	supportTFO := s.supportTFO
	activeCookie := bytes.Clone(s.activeCookie)
	rotatedCookie := bytes.Clone(s.rotatedCookie)
	rejectNoCookie := s.rejectNoCookie
	resetOnWarm := s.resetOnWarmSYN
	dropWarm := s.dropWarmSYN
	peerMSS := s.peerMSS
	synAckPayload := bytes.Clone(s.synAckPayload)
	synAckFIN := s.synAckFIN
	postReply := bytes.Clone(s.postAcceptReply)
	srvSeq := s.serverSeq
	s.serverSeq += 10000
	s.mu.Unlock()

	if dropWarm && len(payload) > 0 {
		return
	}
	if resetOnWarm && len(payload) > 0 {
		s.sendSegment(seg.DestinationPort(), seg.SourcePort(), 0, seg.SequenceNumber()+1, header.TCPFlagRst|header.TCPFlagAck, nil, nil)
		return
	}

	var respOpts []byte
	if peerMSS > 0 {
		respOpts = append(respOpts, tcpOptMSS, 4, byte(peerMSS>>8), byte(peerMSS))
	}
	if hasTS {
		tsOpt := encodeTimestampOption(9999, tsVal)
		respOpts = append(respOpts, tsOpt...)
	}

	ackNum := seg.SequenceNumber() + 1
	var respPayload []byte
	respFlags := header.TCPFlagSyn | header.TCPFlagAck

	if supportTFO && hasTFO {
		switch {
		case len(cookie) == 0:
			// Cookie request priming.
			respOpts = append(respOpts, tcpOptFastOpen, byte(2+len(activeCookie)))
			respOpts = append(respOpts, activeCookie...)
		case rejectNoCookie:
			// Reject TFO data without issuing a new cookie.
		case len(rotatedCookie) > 0 && !bytes.Equal(cookie, rotatedCookie):
			// Simulate rotated cookie: reject payload and return new cookie.
			respOpts = append(respOpts, tcpOptFastOpen, byte(2+len(rotatedCookie)))
			respOpts = append(respOpts, rotatedCookie...)
			s.mu.Lock()
			s.activeCookie = rotatedCookie
			s.mu.Unlock()
		case bytes.Equal(cookie, activeCookie):
			// Accept TFO payload!
			ackNum = seg.SequenceNumber() + 1 + uint32(len(payload))
			respPayload = synAckPayload
			if synAckFIN {
				respFlags |= header.TCPFlagFin
			}
			s.mu.Lock()
			s.received.Reset()
			s.received.Write(payload)
			s.expectSeq = ackNum
			s.established = true
			done := s.wantBytes > 0 && s.received.Len() >= s.wantBytes
			got := s.received.String()
			s.mu.Unlock()
			if done {
				s.streamDone <- got
			}
		}
	}

	for len(respOpts)%4 != 0 {
		respOpts = append(respOpts, tcpOptNOP)
	}
	s.sendSegment(seg.DestinationPort(), seg.SourcePort(), srvSeq, ackNum, respFlags, respOpts, respPayload)

	if len(respPayload) == 0 && len(postReply) > 0 && ackNum > seg.SequenceNumber()+1 {
		var dataOpts []byte
		if hasTS {
			dataOpts = encodeTimestampOption(10000, tsVal)
		}
		s.sendSegment(seg.DestinationPort(), seg.SourcePort(), srvSeq+1, ackNum, header.TCPFlagAck|header.TCPFlagPsh, dataOpts, postReply)
	}
}

func (s *fakeTFOServer) handleACK(seg header.TCP, dataOff int) {
	payload := seg[dataOff:]
	if len(payload) == 0 {
		return
	}
	_, _, _, tsVal, _, hasTS := parseTCPSynOptions(seg[header.TCPMinimumSize:dataOff])

	s.mu.Lock()
	if !s.established || seg.SequenceNumber() != s.expectSeq {
		s.mu.Unlock()
		return
	}
	s.received.Write(payload)
	s.expectSeq += uint32(len(payload))
	ackNum := s.expectSeq
	srvSeq := seg.AckNumber()
	done := s.wantBytes > 0 && s.received.Len() >= s.wantBytes
	got := s.received.String()
	s.mu.Unlock()

	var ackOpts []byte
	if hasTS {
		ackOpts = encodeTimestampOption(10001, tsVal)
	}
	s.sendSegment(seg.DestinationPort(), seg.SourcePort(), srvSeq, ackNum, header.TCPFlagAck, ackOpts, nil)
	if done {
		s.streamDone <- got
	}
}

func (s *fakeTFOServer) sendSegment(srcPort, dstPort uint16, seq, ack uint32, flags header.TCPFlags, opts, payload []byte) {
	tcpHdrLen := header.TCPMinimumSize + len(opts)
	pkt := make([]byte, header.IPv6MinimumSize+tcpHdrLen+len(payload))
	pkt[0] = 0x60

	ip := header.IPv6(pkt)
	ip.SetPayloadLength(uint16(tcpHdrLen + len(payload)))
	ip.SetNextHeader(uint8(header.TCPProtocolNumber))
	ip.SetHopLimit(64)
	ip.SetSourceAddress(tcpip.AddrFrom16(s.srv6.As16()))
	ip.SetDestinationAddress(tcpip.AddrFrom16(s.cli6.As16()))

	seg := header.TCP(pkt[header.IPv6MinimumSize:])
	seg.SetSourcePort(srcPort)
	seg.SetDestinationPort(dstPort)
	seg.SetSequenceNumber(seq)
	seg.SetAckNumber(ack)
	seg[header.TCPDataOffset] = byte(tcpHdrLen/4) << 4
	seg.SetFlags(uint8(flags))
	seg.SetWindowSize(65535)
	copy(seg[header.TCPMinimumSize:tcpHdrLen], opts)
	copy(seg[tcpHdrLen:], payload)
	setIPv6TCPChecksum(pkt)

	s.mu.Lock()
	s.sendID++
	id := s.sendID
	s.mu.Unlock()
	outer := Encapsulate(nil, pkt, s.local4, s.peer4, id)
	_ = s.link.WritePacket(outer)
}

func hasTFOOption(opts []byte) bool {
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 {
			break
		}
		if kind == tcpOptNOP {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == tcpOptFastOpen {
			return true
		}
		i += optLen
	}
	return false
}

func startTFOTestPair(t *testing.T, mtu int) (*Stack, *fakeTFOServer, netip.AddrPort, context.CancelFunc) {
	t.Helper()
	cli4 := netip.MustParseAddr("198.51.100.1")
	srv4 := netip.MustParseAddr("203.0.113.2")
	cli6 := netip.MustParseAddr("2001:db8:a::1")
	srv6 := netip.MustParseAddr("2001:db8:b::2")

	linkCli, linkSrv := newPipeLinkPair()
	st, err := NewStack(cli4, srv4, cli6, mtu, linkCli, nil)
	if err != nil {
		t.Fatalf("NewStack: %v", err)
	}
	srv := newFakeTFOServer(srv4, cli4, srv6, cli6, linkSrv)

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = st.Run(ctx) }()
	go srv.run(ctx)

	t.Cleanup(func() {
		cancel()
		_ = linkCli.Close()
		_ = linkSrv.Close()
		st.CloseStack()
	})
	return st, srv, netip.AddrPortFrom(srv6, 443), cancel
}

func TestStackDialTCPFastOpenColdAndWarm(t *testing.T) {
	st, srv, dst, _ := startTFOTestPair(t, defaultMTU)
	firstPart := []byte("GET / HTTP/1.1\r\nHost: ")
	secondPart := []byte("example.com\r\n\r\n")
	srv.wantBytes = len(firstPart) + len(secondPart)
	srv.postAcceptReply = []byte("HTTP/1.1 200 OK\r\n\r\n")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Cold cache: primes cookie without leaking payload, then sends TFO SYN+data.
	conn, sent, sender, err := st.DialTCPFastOpen(ctx, dst, packet.DialConfig{TCPHint: packet.TCPHintTFO}, firstPart)
	if err != nil {
		t.Fatalf("cold DialTCPFastOpen failed: %v", err)
	}
	defer conn.Close()
	if sent != len(firstPart) {
		t.Fatalf("sent = %d, want %d", sent, len(firstPart))
	}
	if sender != nil {
		t.Fatalf("expected nil sender without TCPHintFake, got %v", sender)
	}
	if _, err := conn.Write(secondPart); err != nil {
		t.Fatalf("conn.Write tail: %v", err)
	}

	select {
	case got := <-srv.streamDone:
		if want := string(firstPart) + string(secondPart); got != want {
			t.Fatalf("server stream = %q, want %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for server stream")
	}

	replyBuf := make([]byte, len(srv.postAcceptReply))
	if _, err := io.ReadFull(conn, replyBuf); err != nil {
		t.Fatalf("ReadFull reply: %v", err)
	}
	if !bytes.Equal(replyBuf, srv.postAcceptReply) {
		t.Fatalf("reply = %q, want %q", replyBuf, srv.postAcceptReply)
	}

	srv.mu.Lock()
	if len(srv.syns) != 2 {
		t.Fatalf("observed SYNs = %d, want 2 (1 prime + 1 warm)", len(srv.syns))
	}
	if !srv.syns[0].hasTFO || len(srv.syns[0].cookie) != 0 || len(srv.syns[0].payload) != 0 {
		t.Fatalf("priming SYN leaked data or missing TFO req: %+v", srv.syns[0])
	}
	if !bytes.Equal(srv.syns[1].cookie, srv.activeCookie) || !bytes.Equal(srv.syns[1].payload, firstPart) {
		t.Fatalf("warm SYN mismatch: cookie=%q payload=%q", srv.syns[1].cookie, srv.syns[1].payload)
	}
	srv.mu.Unlock()

	// 2. Warm cache: single SYN with data, no priming handshake.
	srv.mu.Lock()
	srv.wantBytes = len(firstPart)
	srv.postAcceptReply = nil
	srv.mu.Unlock()

	conn2, sent2, _, err := st.DialTCPFastOpen(ctx, dst, packet.DialConfig{TCPHint: packet.TCPHintTFO}, firstPart)
	if err != nil {
		t.Fatalf("warm DialTCPFastOpen failed: %v", err)
	}
	defer conn2.Close()
	if sent2 != len(firstPart) {
		t.Fatalf("warm sent = %d, want %d", sent2, len(firstPart))
	}
	srv.mu.Lock()
	if len(srv.syns) != 3 {
		t.Fatalf("observed SYNs after warm dial = %d, want 3", len(srv.syns))
	}
	srv.mu.Unlock()
}

func TestStackDialTCPFastOpenUnsupportedServer(t *testing.T) {
	st, srv, dst, _ := startTFOTestPair(t, defaultMTU)
	srv.supportTFO = false

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _, _, err := st.DialTCPFastOpen(ctx, dst, packet.DialConfig{TCPHint: packet.TCPHintTFO}, []byte("secret-client-hello"))
	if !errors.Is(err, packet.ErrFastOpenFailed) {
		t.Fatalf("err = %v, want ErrFastOpenFailed", err)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.syns) != 1 {
		t.Fatalf("observed SYNs = %d, want 1 (fail fast on missing cookie)", len(srv.syns))
	}
	if len(srv.syns[0].payload) != 0 {
		t.Fatalf("priming SYN leaked payload: %q", srv.syns[0].payload)
	}
}

func TestStackDialTCPFastOpenCookieRotation(t *testing.T) {
	st, srv, dst, _ := startTFOTestPair(t, defaultMTU)
	oldCookie := []byte("oldcookie1234567")
	newCookie := []byte("newcookie7654321")
	srv.activeCookie = oldCookie
	srv.rotatedCookie = newCookie
	st.tfo.storeCookie(dst.Addr(), oldCookie, 1440)

	payload := []byte("TLS-ClientHello-Payload")
	srv.wantBytes = len(payload)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, sent, _, err := st.DialTCPFastOpen(ctx, dst, packet.DialConfig{TCPHint: packet.TCPHintTFO}, payload)
	if err != nil {
		t.Fatalf("DialTCPFastOpen with rotated cookie failed: %v", err)
	}
	defer conn.Close()
	if sent != len(payload) {
		t.Fatalf("sent = %d, want %d", sent, len(payload))
	}

	select {
	case got := <-srv.streamDone:
		if got != string(payload) {
			t.Fatalf("server stream = %q, want %q", got, payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for retried TFO payload")
	}

	srv.mu.Lock()
	if len(srv.syns) != 2 {
		srv.mu.Unlock()
		t.Fatalf("observed SYNs = %d, want 2 (1 rejected + 1 retry)", len(srv.syns))
	}
	if !bytes.Equal(srv.syns[0].cookie, oldCookie) || !bytes.Equal(srv.syns[1].cookie, newCookie) {
		t.Fatalf("cookies = (%q, %q), want (%q, %q)", srv.syns[0].cookie, srv.syns[1].cookie, oldCookie, newCookie)
	}
	srv.mu.Unlock()

	select {
	case <-srv.rstCh:
	case <-time.After(time.Second):
		t.Fatal("expected RST sent to peer after rejected TFO SYN-ACK")
	}
}

func TestStackDialTCPFastOpenRejectedWithoutNewCookie(t *testing.T) {
	st, srv, dst, _ := startTFOTestPair(t, defaultMTU)
	stale := []byte("stalecookie12345")
	srv.rejectNoCookie = true
	st.tfo.storeCookie(dst.Addr(), stale, 1440)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _, _, err := st.DialTCPFastOpen(ctx, dst, packet.DialConfig{TCPHint: packet.TCPHintTFO}, []byte("hello"))
	if !errors.Is(err, packet.ErrFastOpenFailed) {
		t.Fatalf("err = %v, want ErrFastOpenFailed", err)
	}
	if _, ok := st.tfo.loadCookie(dst.Addr()); ok {
		t.Fatal("expected stale cookie to be evicted after rejection without new cookie")
	}
	select {
	case <-srv.rstCh:
	case <-time.After(time.Second):
		t.Fatal("expected RST sent to peer after rejected TFO SYN-ACK")
	}
}

func TestStackDialTCPFastOpenSYNACKPiggybackedDataAndFIN(t *testing.T) {
	st, srv, dst, _ := startTFOTestPair(t, defaultMTU)
	st.tfo.storeCookie(dst.Addr(), srv.activeCookie, 1440)
	srv.synAckPayload = []byte("piggybacked-response-in-synack")
	srv.synAckFIN = true

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, sent, _, err := st.DialTCPFastOpen(ctx, dst, packet.DialConfig{TCPHint: packet.TCPHintTFO}, []byte("GET / HTTP/1.0\r\n\r\n"))
	if err != nil {
		t.Fatalf("DialTCPFastOpen failed: %v", err)
	}
	defer conn.Close()
	if sent == 0 {
		t.Fatal("expected non-zero sent bytes")
	}

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, srv.synAckPayload) {
		t.Fatalf("ReadAll = %q, want %q", got, srv.synAckPayload)
	}
}

func TestStackDialTCPFastOpenLargePayloadAndSender(t *testing.T) {
	st, srv, dst, _ := startTFOTestPair(t, defaultMTU)
	st.tfo.storeCookie(dst.Addr(), srv.activeCookie, 1440)

	fullPayload := bytes.Repeat([]byte("A"), 2048)
	srv.wantBytes = len(fullPayload)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, sent, sender, err := st.DialTCPFastOpen(ctx, dst, packet.DialConfig{
		TCPHint: packet.TCPHintTFO | packet.TCPHintTTL,
	}, fullPayload)
	if err != nil {
		t.Fatalf("DialTCPFastOpen large payload failed: %v", err)
	}
	defer conn.Close()

	// MTU 1280 -> localMSS 1220 -> minus 40-byte max TCP options = 1180 bytes.
	wantMax := defaultMTU - header.IPv6MinimumSize - header.TCPMinimumSize - tcpMaxOptionSize
	if sent != wantMax {
		t.Fatalf("sent = %d, want %d", sent, wantMax)
	}
	if sender == nil {
		t.Fatal("expected non-nil PacketSender when TCPHintTTL is set")
	}

	srv.mu.Lock()
	if len(srv.syns) != 1 {
		t.Fatalf("observed SYNs = %d, want 1", len(srv.syns))
	}
	wantPostTFOSeq := srv.syns[0].seq + 1 + uint32(sent)
	srv.mu.Unlock()
	if sender.Seq() != wantPostTFOSeq {
		t.Fatalf("sender.Seq() = %d, want %d (right after TFO SYN payload)", sender.Seq(), wantPostTFOSeq)
	}

	if _, err := conn.Write(fullPayload[sent:]); err != nil {
		t.Fatalf("conn.Write tail: %v", err)
	}
	select {
	case got := <-srv.streamDone:
		if got != string(fullPayload) {
			t.Fatalf("server stream len = %d, want %d", len(got), len(fullPayload))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for full large payload")
	}
}

func TestStackDialTCPFastOpenSYNX2(t *testing.T) {
	st, srv, dst, _ := startTFOTestPair(t, defaultMTU)
	st.tfo.storeCookie(dst.Addr(), srv.activeCookie, 1440)
	payload := []byte("synx2-tfo-payload")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, sent, _, err := st.DialTCPFastOpen(ctx, dst, packet.DialConfig{
		TCPHint: packet.TCPHintTFO | packet.TCPHintSYNX2,
	}, payload)
	if err != nil {
		t.Fatalf("DialTCPFastOpen SYNX2 failed: %v", err)
	}
	defer conn.Close()
	if sent != len(payload) {
		t.Fatalf("sent = %d, want %d", sent, len(payload))
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.syns) != 2 {
		t.Fatalf("observed SYNs = %d, want 2 duplicated TFO SYNs", len(srv.syns))
	}
	for i, syn := range srv.syns {
		if !bytes.Equal(syn.cookie, srv.activeCookie) || !bytes.Equal(syn.payload, payload) {
			t.Fatalf("SYN[%d] was not rewritten with TFO cookie+payload: %+v", i, syn)
		}
	}
}

func TestStackDialTCPFastOpenResetBeforeAccept(t *testing.T) {
	st, srv, dst, _ := startTFOTestPair(t, defaultMTU)
	st.tfo.storeCookie(dst.Addr(), srv.activeCookie, 1440)
	srv.resetOnWarmSYN = true

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	_, _, _, err := st.DialTCPFastOpen(ctx, dst, packet.DialConfig{TCPHint: packet.TCPHintTFO}, []byte("hello"))
	if err == nil {
		t.Fatal("expected error when peer replies with RST+ACK")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected fast RST failure, timed out after %v: %v", time.Since(start), err)
	}
}

func TestStackDialTCPFastOpenBlackholeTimeout(t *testing.T) {
	origTimeout := tfoHandshakeTimeout
	tfoHandshakeTimeout = 150 * time.Millisecond
	defer func() { tfoHandshakeTimeout = origTimeout }()

	st, srv, dst, _ := startTFOTestPair(t, defaultMTU)
	st.tfo.storeCookie(dst.Addr(), srv.activeCookie, 1440)
	srv.dropWarmSYN = true

	// Use a long caller context (like config's 65535ms default) and verify
	// the per-attempt TFO handshake guard fails fast with ErrFastOpenFailed.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()
	_, _, _, err := st.DialTCPFastOpen(ctx, dst, packet.DialConfig{TCPHint: packet.TCPHintTFO}, []byte("blackholed-tfo"))
	if !errors.Is(err, packet.ErrFastOpenFailed) {
		t.Fatalf("err = %v, want ErrFastOpenFailed", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("blackhole TFO took %v, expected bounded handshake timeout", elapsed)
	}
}
