//go:build tunnel

package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
)

type pipeLink struct {
	rx     chan []byte
	tx     chan []byte
	closed chan struct{}
	once   sync.Once
}

func newPipeLinkPair() (*pipeLink, *pipeLink) {
	aToB := make(chan []byte, 256)
	bToA := make(chan []byte, 256)
	a := &pipeLink{rx: bToA, tx: aToB, closed: make(chan struct{})}
	b := &pipeLink{rx: aToB, tx: bToA, closed: make(chan struct{})}
	return a, b
}

func (l *pipeLink) ReadPacket(buf []byte) (int, error) {
	select {
	case <-l.closed:
		return 0, net.ErrClosed
	case pkt := <-l.rx:
		if len(pkt) > len(buf) {
			return 0, io.ErrShortBuffer
		}
		return copy(buf, pkt), nil
	}
}

func (l *pipeLink) WritePacket(pkt []byte) error {
	select {
	case <-l.closed:
		return net.ErrClosed
	default:
	}
	cp := bytes.Clone(pkt)
	select {
	case <-l.closed:
		return net.ErrClosed
	case l.tx <- cp:
		return nil
	}
}

func (l *pipeLink) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func makeDummyIPv6(src, dst netip.Addr, tc byte, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60 | (tc >> 4)
	pkt[1] = tc << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 59 // No Next Header
	pkt[7] = 64
	copy(pkt[8:24], src.AsSlice())
	copy(pkt[24:40], dst.AsSlice())
	copy(pkt[40:], payload)
	return pkt
}

func TestEncapsulateDecapsulateAndECN(t *testing.T) {
	local4 := netip.MustParseAddr("198.51.100.1")
	peer4 := netip.MustParseAddr("203.0.113.2")
	src6 := netip.MustParseAddr("2001:db8::1")
	dst6 := netip.MustParseAddr("2001:db8::2")

	// ECT(0) = 0x02 in inner traffic class
	inner := makeDummyIPv6(src6, dst6, 0x02, []byte("hello"))
	outer := Encapsulate(nil, inner, local4, peer4, 42)
	if len(outer) != ipv4Header+len(inner) {
		t.Fatalf("outer len = %d, want %d", len(outer), ipv4Header+len(inner))
	}
	if outer[9] != ipv4Protocol {
		t.Fatalf("outer protocol = %d, want %d", outer[9], ipv4Protocol)
	}
	if outer[1] != 0x02 {
		t.Fatalf("outer TOS = 0x%02x, want 0x02", outer[1])
	}

	// Wrong peer should be rejected.
	if got := Decapsulate(bytes.Clone(outer), netip.MustParseAddr("1.2.3.4"), peer4); got != nil {
		t.Fatalf("expected nil for mismatched outer source, got %x", got)
	}

	// Simulate router marking CE (0x03) on outer header; ECT(0) inner should become CE.
	outerCE := bytes.Clone(outer)
	outerCE[1] = (outerCE[1] &^ 0x03) | 0x03
	got := Decapsulate(outerCE, local4, peer4)
	if got == nil {
		t.Fatal("Decapsulate returned nil for valid CE+ECT(0) packet")
	}
	if innerECN := (got[1] >> 4) & 0x03; innerECN != 3 {
		t.Fatalf("inner ECN = %d, want 3 (CE)", innerECN)
	}

	// RFC 6040: outer CE with inner Not-ECT must be dropped.
	innerNotECT := makeDummyIPv6(src6, dst6, 0x00, []byte("dropme"))
	outerNotECT := Encapsulate(nil, innerNotECT, local4, peer4, 43)
	outerNotECT[1] |= 0x03
	if got := Decapsulate(outerNotECT, local4, peer4); got != nil {
		t.Fatalf("expected drop for CE + Not-ECT, got %d bytes", len(got))
	}
}

func TestSixToFourAddressingAndAntiSpoofing(t *testing.T) {
	if !IsPublicIPv4(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("1.1.1.1 should be public")
	}
	for _, reserved := range []string{"10.0.0.1", "127.0.0.1", "169.254.0.1", "172.16.0.1", "192.168.1.1", "224.0.0.1"} {
		if IsPublicIPv4(netip.MustParseAddr(reserved)) {
			t.Fatalf("%s should not be treated as public 6to4 IPv4", reserved)
		}
	}

	cfg, err := ParseSixToFourConfig("8.8.8.8", "", "")
	if err != nil {
		t.Fatalf("ParseSixToFourConfig failed: %v", err)
	}
	wantInner := netip.MustParseAddr("2002:0808:0808::1")
	if cfg.Inner != wantInner {
		t.Fatalf("Inner = %s, want %s", cfg.Inner, wantInner)
	}
	if cfg.Relay != DefaultSixToFourRelay {
		t.Fatalf("Relay = %s, want %s", cfg.Relay, DefaultSixToFourRelay)
	}

	// Direct 2002::/16 peer routes directly to embedded IPv4.
	peer6 := netip.MustParseAddr("2002:0101:0101::1")
	dst4, err := cfg.Destination(peer6)
	if err != nil || dst4 != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("Destination(%s) = (%s, %v), want (1.1.1.1, nil)", peer6, dst4, err)
	}

	// Native IPv6 routes via relay.
	native6 := netip.MustParseAddr("2606:4700:4700::1111")
	dst4, err = cfg.Destination(native6)
	if err != nil || dst4 != DefaultSixToFourRelay {
		t.Fatalf("Destination(%s) = (%s, %v), want (%s, nil)", native6, dst4, err, DefaultSixToFourRelay)
	}

	// Valid inbound from 2002::/16 peer matching outer source.
	validDirect := Encapsulate(nil, makeDummyIPv6(peer6, cfg.Inner, 0, []byte("ok")), netip.MustParseAddr("1.1.1.1"), cfg.Local, 1)
	if cfg.Decapsulate(validDirect) == nil {
		t.Fatal("expected valid direct 6to4 packet to be accepted")
	}

	// Spoofed inbound: inner source claims 1.1.1.1, outer source is 9.9.9.9.
	spoofDirect := Encapsulate(nil, makeDummyIPv6(peer6, cfg.Inner, 0, []byte("bad")), netip.MustParseAddr("9.9.9.9"), cfg.Local, 2)
	if cfg.Decapsulate(spoofDirect) != nil {
		t.Fatal("expected spoofed 6to4 direct packet to be rejected")
	}

	// Valid inbound native IPv6 from configured relay.
	validRelay := Encapsulate(nil, makeDummyIPv6(native6, cfg.Inner, 0, []byte("ok")), cfg.Relay, cfg.Local, 3)
	if cfg.Decapsulate(validRelay) == nil {
		t.Fatal("expected valid relay 6to4 packet to be accepted")
	}

	// Spoofed native IPv6 not coming from configured relay.
	spoofRelay := Encapsulate(nil, makeDummyIPv6(native6, cfg.Inner, 0, []byte("bad")), netip.MustParseAddr("9.9.9.9"), cfg.Local, 4)
	if cfg.Decapsulate(spoofRelay) != nil {
		t.Fatal("expected native IPv6 from non-relay source to be rejected")
	}
}

func TestSixIn4EndToEndTCPAndUDP(t *testing.T) {
	linkA, linkB := newPipeLinkPair()
	defer linkA.Close()
	defer linkB.Close()

	a4 := netip.MustParseAddr("198.51.100.1")
	b4 := netip.MustParseAddr("203.0.113.1")
	a6 := netip.MustParseAddr("2001:db8:1::2")
	b6 := netip.MustParseAddr("2001:db8:1::1")

	stackA, err := NewStack(a4, b4, a6, 1280, linkA, nil)
	if err != nil {
		t.Fatalf("NewStack A: %v", err)
	}
	defer stackA.CloseStack()

	stackB, err := NewStack(b4, a4, b6, 1280, linkB, nil)
	if err != nil {
		t.Fatalf("NewStack B: %v", err)
	}
	defer stackB.CloseStack()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = stackA.Run(ctx) }()
	go func() { _ = stackB.Run(ctx) }()

	// TCP echo over 6in4.
	ln, err := stackB.ListenTCP(8080)
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	go func() {
		srv, err := ln.Accept()
		if err != nil {
			return
		}
		defer srv.Close()
		_, _ = io.Copy(srv, srv)
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	cli, err := stackA.DialTCP(dialCtx, netip.AddrPortFrom(b6, 8080))
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer cli.Close()

	want := "hello-6in4-tcp"
	if _, err := cli.Write([]byte(want)); err != nil {
		t.Fatalf("TCP write: %v", err)
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(cli, buf); err != nil {
		t.Fatalf("TCP read: %v", err)
	}
	if string(buf) != want {
		t.Fatalf("TCP echo = %q, want %q", buf, want)
	}

	// UDP echo over 6in4.
	pc, err := stackB.ListenUDP(9090)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer pc.Close()

	go func() {
		var pkt [1500]byte
		n, addr, err := pc.ReadFrom(pkt[:])
		if err == nil {
			_, _ = pc.WriteTo(pkt[:n], addr)
		}
	}()

	uconn, err := stackA.DialUDP(netip.AddrPortFrom(b6, 9090))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer uconn.Close()

	wantUDP := "hello-6in4-udp"
	if _, err := uconn.Write([]byte(wantUDP)); err != nil {
		t.Fatalf("UDP write: %v", err)
	}
	_ = uconn.SetReadDeadline(time.Now().Add(5 * time.Second))
	ubuf := make([]byte, 64)
	n, err := uconn.Read(ubuf)
	if err != nil {
		t.Fatalf("UDP read: %v", err)
	}
	if string(ubuf[:n]) != wantUDP {
		t.Fatalf("UDP echo = %q, want %q", ubuf[:n], wantUDP)
	}
}

func TestSixToFourEndToEndDirectTCP(t *testing.T) {
	linkA, linkB := newPipeLinkPair()
	defer linkA.Close()
	defer linkB.Close()

	cfgA, err := ParseSixToFourConfig("8.8.8.8", "", "")
	if err != nil {
		t.Fatalf("ParseSixToFourConfig A: %v", err)
	}
	cfgB, err := ParseSixToFourConfig("1.1.1.1", "", "")
	if err != nil {
		t.Fatalf("ParseSixToFourConfig B: %v", err)
	}

	stackA, err := NewStack(cfgA.Local, cfgA.Relay, cfgA.Inner, 1280, linkA, cfgA)
	if err != nil {
		t.Fatalf("NewStack A: %v", err)
	}
	defer stackA.CloseStack()

	stackB, err := NewStack(cfgB.Local, cfgB.Relay, cfgB.Inner, 1280, linkB, cfgB)
	if err != nil {
		t.Fatalf("NewStack B: %v", err)
	}
	defer stackB.CloseStack()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = stackA.Run(ctx) }()
	go func() { _ = stackB.Run(ctx) }()

	ln, err := stackB.ListenTCP(4430)
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()
	go func() {
		srv, err := ln.Accept()
		if err != nil {
			return
		}
		defer srv.Close()
		_, _ = io.Copy(srv, srv)
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	cli, err := stackA.DialTCP(dialCtx, netip.AddrPortFrom(cfgB.Inner, 4430))
	if err != nil {
		t.Fatalf("DialTCP 6to4: %v", err)
	}
	defer cli.Close()

	want := "hello-6to4"
	if _, err := cli.Write([]byte(want)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(cli, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestIPv4FragmentAndReassemble(t *testing.T) {
	src4 := netip.MustParseAddr("198.51.100.1")
	dst4 := netip.MustParseAddr("203.0.113.2")
	payload := bytes.Repeat([]byte{0xab}, 1200)
	inner := makeDummyIPv6(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 0, payload)
	outer := Encapsulate(nil, inner, src4, dst4, 777)

	frags, err := fragmentIPv4Packet(outer, 500)
	if err != nil {
		t.Fatalf("fragmentIPv4Packet: %v", err)
	}
	if len(frags) < 3 {
		t.Fatalf("expected >= 3 fragments, got %d", len(frags))
	}

	r := newIPv4Reassembler(dst4, src4)
	now := time.Now()
	// Feed in reverse order to test out-of-order reassembly.
	var assembled []byte
	for i := len(frags) - 1; i >= 0; i-- {
		assembled = r.accept(frags[i], now)
		if i > 0 && assembled != nil {
			t.Fatalf("reassembled early at fragment %d", i)
		}
	}
	if assembled == nil {
		t.Fatal("failed to reassemble fragments")
	}
	if !bytes.Equal(assembled, outer) {
		t.Fatalf("reassembled packet differs from original (len %d vs %d)", len(assembled), len(outer))
	}
}

func TestHEConfigAndUpdater(t *testing.T) {
	if _, err := parseHEConfig(&Settings{TunnelID: "123", Username: "u", UpdateKey: "k"}, Protocol6to4); err == nil {
		t.Fatal("expected error for HE with 6to4")
	}
	if _, err := parseHEConfig(&Settings{TunnelID: "abc", Username: "u", UpdateKey: "k"}, Protocol6in4); err == nil {
		t.Fatal("expected error for non-numeric tunnel_id")
	}
	if _, err := parseHEConfig(&Settings{TunnelID: "123", Username: "u", UpdateKey: "k", Interval: 30}, Protocol6in4); err == nil {
		t.Fatal("expected error for interval < 60")
	}

	settings, err := parseHEConfig(&Settings{IP6Addr: "2001:db8:1::2", TunnelID: "12345", Username: "alice", Password: "pw"}, Protocol6in4)
	if err != nil {
		t.Fatalf("parseHEConfig failed: %v", err)
	}
	if settings.key != "pw" || settings.interval != heDefaultInterval {
		t.Fatalf("unexpected parsed settings: %+v", settings)
	}

	var calls int
	u := heUpdater{settings: *settings, endpoint: "https://example.test/nic/update"}
	ip := netip.MustParseAddr("8.8.8.8")
	fetch := func(_ context.Context, endpoint, user, key string, local netip.Addr) ([]byte, error) {
		calls++
		if !strings.Contains(endpoint, "hostname=12345") || !strings.Contains(endpoint, "myip=8.8.8.8") {
			t.Fatalf("unexpected endpoint %q", endpoint)
		}
		if user != "alice" || key != "pw" || local != ip {
			t.Fatalf("unexpected auth/local: %q %q %s", user, key, local)
		}
		return []byte("good 8.8.8.8"), nil
	}

	if err := u.update(context.Background(), fetch, ip); err != nil {
		t.Fatalf("first update failed: %v", err)
	}
	// Repeating with same IP should be a no-op.
	if err := u.update(context.Background(), fetch, ip); err != nil {
		t.Fatalf("second update failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("fetch called %d times, want 1", calls)
	}

	// Bad auth should return a sanitized error.
	badFetch := func(context.Context, string, string, string, netip.Addr) ([]byte, error) {
		return []byte("badauth"), nil
	}
	if err := u.update(context.Background(), badFetch, netip.MustParseAddr("1.1.1.1")); err == nil || !strings.Contains(err.Error(), "badauth") {
		t.Fatalf("expected badauth error, got %v", err)
	}
}

func TestSelectInterfaceIPv4AndManagerLifecycle(t *testing.T) {
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("192.168.1.10"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("8.8.8.8"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("1.1.1.1"), Mask: net.CIDRMask(24, 32)},
	}
	// Prefers smallest public IPv4 deterministically.
	ip, err := selectInterfaceIPv4(addrs, netip.Addr{}, netip.Addr{}, true)
	if err != nil || ip != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("selectInterfaceIPv4 = (%s, %v), want 1.1.1.1", ip, err)
	}
	// Keeps preferred IP if still present.
	ip, err = selectInterfaceIPv4(addrs, netip.MustParseAddr("8.8.8.8"), netip.Addr{}, true)
	if err != nil || ip != netip.MustParseAddr("8.8.8.8") {
		t.Fatalf("selectInterfaceIPv4 preferred = (%s, %v), want 8.8.8.8", ip, err)
	}
	// Plain 6in4 falls back to private unicast IPv4 behind NAT.
	privateOnly := []net.Addr{
		&net.IPNet{IP: net.ParseIP("192.168.1.10"), Mask: net.CIDRMask(24, 32)},
	}
	ip, err = selectInterfaceIPv4(privateOnly, netip.Addr{}, netip.Addr{}, false)
	if err != nil || ip != netip.MustParseAddr("192.168.1.10") {
		t.Fatalf("selectInterfaceIPv4 private fallback = (%s, %v), want 192.168.1.10", ip, err)
	}
	if _, err := selectInterfaceIPv4(privateOnly, netip.Addr{}, netip.Addr{}, true); err == nil {
		t.Fatal("expected error when requirePublic=true and only private IPv4 exists")
	}

	// Verify Manager brings up 6to4, derives IPv6 from device IPv4, and updates cleanly on Close.
	var currentIP atomic.Pointer[netip.Addr]
	ip1 := netip.MustParseAddr("8.8.8.8")
	currentIP.Store(&ip1)

	var opened atomic.Int32
	mgr, err := newManager(
		Config{
			Name:     "test-6to4",
			Protocol: Protocol6to4,
			Device:   "eth0",
		},
		func(_ string, _, _ netip.Addr, _ bool) (interfaceAddress, error) {
			return interfaceAddress{ip: *currentIP.Load(), index: 1}, nil
		},
		func(_, _ netip.Addr, _ string) (PacketLink, error) {
			opened.Add(1)
			a, _ := newPipeLinkPair()
			return a, nil
		},
		nil,
	)
	if err != nil {
		t.Fatalf("newManager: %v", err)
	}
	defer mgr.Close()

	if got := mgr.LocalAddr(); got != netip.MustParseAddr("2002:0808:0808::1") {
		t.Fatalf("LocalAddr = %s, want 2002:0808:0808::1", got)
	}
	if opened.Load() != 1 {
		t.Fatalf("opened = %d, want 1", opened.Load())
	}

	// Simulate IPv4 address change on device and trigger refresh.
	ip2 := netip.MustParseAddr("1.1.1.1")
	currentIP.Store(&ip2)
	if err := mgr.refresh(); err != nil {
		t.Fatalf("refresh after IP change: %v", err)
	}
	if got := mgr.LocalAddr(); got != netip.MustParseAddr("2002:0101:0101::1") {
		t.Fatalf("LocalAddr after renumber = %s, want 2002:0101:0101::1", got)
	}
	if opened.Load() != 2 {
		t.Fatalf("opened after renumber = %d, want 2", opened.Load())
	}
}

type filteringPipeLink struct {
	*pipeLink
	onWrite func(pkt []byte) (drop bool)
}

func (l *filteringPipeLink) WritePacket(pkt []byte) error {
	if l.onWrite != nil && l.onWrite(pkt) {
		return nil
	}
	return l.pipeLink.WritePacket(pkt)
}

func TestTunnelTCPAndUDPInjection(t *testing.T) {
	rawA, rawB := newPipeLinkPair()
	defer rawA.Close()
	defer rawB.Close()

	var (
		mu             sync.Mutex
		droppedLowTTL  [][]byte
		capturedUDPTTL [][]byte
	)
	linkA := &filteringPipeLink{
		pipeLink: rawA,
		onWrite: func(pkt []byte) bool {
			if len(pkt) < ipv4Header+header.IPv6MinimumSize {
				return false
			}
			inner := pkt[ipv4Header:]
			hopLimit := inner[7]
			nextHdr := inner[6]
			if nextHdr == uint8(header.UDPProtocolNumber) && hopLimit <= 3 {
				mu.Lock()
				capturedUDPTTL = append(capturedUDPTTL, bytes.Clone(inner))
				mu.Unlock()
				return true
			}
			if nextHdr == uint8(header.TCPProtocolNumber) && hopLimit <= 3 {
				mu.Lock()
				droppedLowTTL = append(droppedLowTTL, bytes.Clone(inner))
				mu.Unlock()
				return true
			}
			return false
		},
	}

	a4 := netip.MustParseAddr("198.51.100.1")
	b4 := netip.MustParseAddr("203.0.113.1")
	a6 := netip.MustParseAddr("2001:db8:2::2")
	b6 := netip.MustParseAddr("2001:db8:2::1")

	stackA, err := NewStack(a4, b4, a6, 1280, linkA, nil)
	if err != nil {
		t.Fatalf("NewStack A: %v", err)
	}
	defer stackA.CloseStack()

	stackB, err := NewStack(b4, a4, b6, 1280, rawB, nil)
	if err != nil {
		t.Fatalf("NewStack B: %v", err)
	}
	defer stackB.CloseStack()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = stackA.Run(ctx) }()
	go func() { _ = stackB.Run(ctx) }()

	// 1. TCP packet injection end-to-end + header inspection.
	ln, err := stackB.ListenTCP(8443)
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	receivedCh := make(chan string, 1)
	go func() {
		srv, err := ln.Accept()
		if err != nil {
			return
		}
		defer srv.Close()
		buf := make([]byte, 16)
		if _, err := io.ReadFull(srv, buf); err == nil {
			receivedCh <- string(buf)
		}
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	cli, sender, err := stackA.DialTCPWithSender(dialCtx, netip.AddrPortFrom(b6, 8443), packet.DialConfig{
		TCPHint: packet.TCPHintTTL | packet.TCPHintFrag,
	})
	if err != nil {
		t.Fatalf("DialTCPWithSender: %v", err)
	}
	defer cli.Close()
	if sender == nil {
		t.Fatal("expected non-nil PacketSender from DialTCPWithSender")
	}

	ts := sender.(*tunnelPacketSender)
	origSeq := ts.Seq()

	// Inspect crafted packets across TCP hint variants.
	checkBuilt := func(name string, hint uint32, ttl uint8, verify func(ip header.IPv6, tcp header.TCP)) {
		t.Helper()
		pkts, err := ts.buildModifiedTCPPackets([]byte("fake-payload-123"), hint, ttl)
		if err != nil || len(pkts) != 1 {
			t.Fatalf("%s: buildModifiedTCPPackets = (%d, %v), want (1, nil)", name, len(pkts), err)
		}
		ip := header.IPv6(pkts[0])
		seg := header.TCP(pkts[0][header.IPv6MinimumSize:])
		verify(ip, seg)
	}

	checkBuilt("ttl", packet.TCPHintTTL, 2, func(ip header.IPv6, seg header.TCP) {
		if ip.HopLimit() != 2 {
			t.Fatalf("HopLimit = %d, want 2", ip.HopLimit())
		}
		pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(seg)))
		if checksum.Checksum(seg, pseudo) != 0xFFFF {
			t.Fatalf("expected valid TCP checksum for TTL packet")
		}
	})
	checkBuilt("w-csum", packet.TCPHintWCSUM, 0, func(ip header.IPv6, seg header.TCP) {
		pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(seg)))
		if checksum.Checksum(seg, pseudo) == 0xFFFF {
			t.Fatalf("expected invalid TCP checksum for w-csum packet")
		}
	})
	checkBuilt("w-seq", packet.TCPHintWSEQ, 0, func(_ header.IPv6, seg header.TCP) {
		if seg.SequenceNumber() != origSeq-1 {
			t.Fatalf("w-seq Seq = %d, want %d", seg.SequenceNumber(), origSeq-1)
		}
		if pl := seg.Payload(); len(pl) == 0 || pl[0] != 0xFF {
			t.Fatalf("w-seq payload prefix = %x, want 0xFF", pl)
		}
	})
	checkBuilt("n-ack", packet.TCPHintNACK, 0, func(_ header.IPv6, seg header.TCP) {
		if seg.Flags()&header.TCPFlagAck != 0 || seg.AckNumber() != 0 {
			t.Fatalf("n-ack flags=%v ack=%d, want ACK cleared and 0", seg.Flags(), seg.AckNumber())
		}
	})
	checkBuilt("w-ack", packet.TCPHintWACK, 0, func(_ header.IPv6, seg header.TCP) {
		if seg.AckNumber() != ts.ack+uint32(ts.window) {
			t.Fatalf("w-ack ack=%d, want %d", seg.AckNumber(), ts.ack+uint32(ts.window))
		}
	})
	checkBuilt("w-md5", packet.TCPHintWMD5, 0, func(_ header.IPv6, seg header.TCP) {
		opts := seg.Options()
		if len(opts) != 20 || opts[2] != 19 || opts[3] != 18 {
			t.Fatalf("unexpected MD5 options: %x", opts)
		}
	})
	checkBuilt("tcp-badopt", packet.TCPHintBadOpt, 0, func(_ header.IPv6, seg header.TCP) {
		opts := seg.Options()
		if len(opts) != 40 || !bytes.Equal(opts[36:], []byte{253, 255, 0, 0}) {
			t.Fatalf("unexpected badopt options: %x", opts)
		}
	})
	checkBuilt("w-time", packet.TCPHintWTIME, 0, func(_ header.IPv6, seg header.TCP) {
		opts := seg.ParsedOptions()
		if !opts.TS {
			t.Fatal("expected TCP timestamp option for w-time")
		}
	})

	checkIPv6Ext := func(name string, hint uint32, wantNext uint8, wantExt int, verifySeg func(ext []byte, seg header.TCP)) {
		t.Helper()
		pkts, err := ts.buildModifiedTCPPackets([]byte("fake-payload-123"), hint, 0)
		if err != nil || len(pkts) != 1 {
			t.Fatalf("%s: buildModifiedTCPPackets = (%d, %v), want (1, nil)", name, len(pkts), err)
		}
		raw := pkts[0]
		ip := header.IPv6(raw)
		if ip.NextHeader() != wantNext {
			t.Fatalf("%s: IPv6 NextHeader = %d, want %d", name, ip.NextHeader(), wantNext)
		}
		if int(ip.PayloadLength()) != len(raw)-header.IPv6MinimumSize {
			t.Fatalf("%s: IPv6 PayloadLength = %d, want %d", name, ip.PayloadLength(), len(raw)-header.IPv6MinimumSize)
		}
		ext := raw[header.IPv6MinimumSize : header.IPv6MinimumSize+wantExt]
		seg := header.TCP(raw[header.IPv6MinimumSize+wantExt:])
		pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(seg)))
		if checksum.Checksum(seg, pseudo) != 0xFFFF {
			t.Fatalf("%s: expected valid TCP checksum", name)
		}
		if verifySeg != nil {
			verifySeg(ext, seg)
		}
	}
	checkIPv6Ext("ipv6-ah", packet.TCPHintIPv6AH, 51, 24, func(ext []byte, _ header.TCP) {
		if ext[0] != 6 || ext[1] != 4 {
			t.Fatalf("unexpected AH header: %x", ext)
		}
	})
	checkIPv6Ext("ipv6-destopt", packet.TCPHintIPv6DestOpt, 60, 8, func(ext []byte, _ header.TCP) {
		if !bytes.Equal(ext, []byte{6, 0, 0x41, 4, 0, 0, 0, 0}) {
			t.Fatalf("unexpected DestOpt header: %x", ext)
		}
	})
	checkIPv6Ext("ipv6-padn", packet.TCPHintIPv6PadN, 60, 8, func(ext []byte, _ header.TCP) {
		if !bytes.Equal(ext, []byte{6, 0, 0x01, 4, 1, 0, 0, 0}) {
			t.Fatalf("unexpected PadN header: %x", ext)
		}
	})
	checkIPv6Ext("ipv6-destopt+ah", packet.TCPHintIPv6DestOpt|packet.TCPHintIPv6AH, 60, 32, func(ext []byte, _ header.TCP) {
		if ext[0] != 51 || ext[8] != 6 || ext[9] != 4 {
			t.Fatalf("unexpected DestOpt+AH chain: %x", ext)
		}
	})
	checkIPv6Ext("ipv6-ah+badopt", packet.TCPHintIPv6AH|packet.TCPHintBadOpt, 51, 24, func(_ []byte, seg header.TCP) {
		opts := seg.Options()
		if len(opts) != 40 || !bytes.Equal(opts[36:], []byte{253, 255, 0, 0}) {
			t.Fatalf("unexpected badopt options: %x", opts)
		}
	})
	checkIPv6Ext("ipv6-destopt+w-md5", packet.TCPHintIPv6DestOpt|packet.TCPHintWMD5, 60, 8, func(_ []byte, seg header.TCP) {
		opts := seg.Options()
		if len(opts) != 20 || opts[2] != 19 || opts[3] != 18 {
			t.Fatalf("unexpected MD5 options: %x", opts)
		}
	})

	// Inject a HopLimit=2 fake payload (dropped by linkA before stackB), then send real payload.
	if err := sender.SendModifiedPacket([]byte("POISON_DATA_XXXX"), packet.TCPHintTTL, 2, 1); err != nil {
		t.Fatalf("SendModifiedPacket: %v", err)
	}
	realPayload := "REAL_PAYLOAD_123"
	if _, err := cli.Write([]byte(realPayload)); err != nil {
		t.Fatalf("cli.Write: %v", err)
	}
	select {
	case got := <-receivedCh:
		if got != realPayload {
			t.Fatalf("server received %q, want %q", got, realPayload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server to receive real payload")
	}

	mu.Lock()
	lowTTLCount := len(droppedLowTTL)
	mu.Unlock()
	if lowTTLCount != 1 {
		t.Fatalf("expected 1 low-TTL fake TCP packet on wire, got %d", lowTTLCount)
	}

	// 2. UDP / QUIC HopLimit override via netutil.UDPTTLWriter.
	uconn, err := stackA.DialUDP(netip.AddrPortFrom(b6, 443))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer uconn.Close()
	if !netutil.CanWriteUDPWithTTL(uconn) {
		t.Fatal("tunnel UDPConn must implement netutil.UDPTTLWriter")
	}
	fakeQUIC := []byte("fake-quic-initial")
	if err := netutil.WriteUDPDatagramsWithTTL(uconn, [][]byte{fakeQUIC}, 3, 64); err != nil {
		t.Fatalf("WriteUDPDatagramsWithTTL: %v", err)
	}

	mu.Lock()
	udpCount := len(capturedUDPTTL)
	var udpPkt []byte
	if udpCount > 0 {
		udpPkt = capturedUDPTTL[0]
	}
	mu.Unlock()
	if udpCount != 1 {
		t.Fatalf("expected 1 low-TTL fake UDP packet on wire, got %d", udpCount)
	}
	ip6 := header.IPv6(udpPkt)
	u := header.UDP(udpPkt[header.IPv6MinimumSize:])
	if ip6.HopLimit() != 3 || u.DestinationPort() != 443 || string(u.Payload()) != string(fakeQUIC) {
		t.Fatalf("unexpected UDP TTL packet: hop=%d dport=%d payload=%q", ip6.HopLimit(), u.DestinationPort(), u.Payload())
	}
	pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip6.SourceAddress(), ip6.DestinationAddress(), u.Length())
	if checksum.Checksum(u, pseudo) != 0xFFFF {
		t.Fatal("expected valid IPv6 UDP checksum on low-TTL packet")
	}
}

func TestTunnelRandFlow(t *testing.T) {
	rawA, rawB := newPipeLinkPair()
	defer rawA.Close()
	defer rawB.Close()

	var (
		mu         sync.Mutex
		synFlow    uint32
		fakeFlows  []uint32
		realFlows  []uint32
		afterFlows []uint32
		helloStart uint32
		helloEnd   uint32
		rangeSet   bool
	)
	linkA := &filteringPipeLink{
		pipeLink: rawA,
		onWrite: func(pkt []byte) bool {
			if len(pkt) < ipv4Header+header.IPv6MinimumSize+header.TCPMinimumSize {
				return false
			}
			inner := pkt[ipv4Header:]
			if inner[6] != uint8(header.TCPProtocolNumber) {
				return false
			}
			seg := header.TCP(inner[header.IPv6MinimumSize:])
			fl := binary.BigEndian.Uint32(inner[0:4]) & 0x000fffff
			mu.Lock()
			defer mu.Unlock()
			if seg.Flags()&header.TCPFlagSyn != 0 {
				synFlow = fl
				return false
			}
			if rangeSet && len(seg.Payload()) > 0 {
				seq := seg.SequenceNumber()
				if int32(seq-helloStart) >= 0 && int32(helloEnd-seq) > 0 {
					if fl != synFlow {
						realFlows = append(realFlows, fl)
					} else {
						fakeFlows = append(fakeFlows, fl)
					}
				} else if int32(seq-helloEnd) >= 0 {
					afterFlows = append(afterFlows, fl)
				}
			}
			return false
		},
	}

	a4 := netip.MustParseAddr("198.51.100.11")
	b4 := netip.MustParseAddr("203.0.113.11")
	a6 := netip.MustParseAddr("2001:db8:3::2")
	b6 := netip.MustParseAddr("2001:db8:3::1")

	stackA, err := NewStack(a4, b4, a6, 1280, linkA, nil)
	if err != nil {
		t.Fatalf("NewStack A: %v", err)
	}
	defer stackA.CloseStack()
	stackB, err := NewStack(b4, a4, b6, 1280, rawB, nil)
	if err != nil {
		t.Fatalf("NewStack B: %v", err)
	}
	defer stackB.CloseStack()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = stackA.Run(ctx) }()
	go func() { _ = stackB.Run(ctx) }()

	ln, err := stackB.ListenTCP(9443)
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	hello := []byte("HELLO_FRAGMENT_PAYLOAD_1234567890")
	after := []byte("AFTER_HELLO_DATA")
	totalWant := len(hello) + len(after)
	doneCh := make(chan string, 1)
	go func() {
		srv, err := ln.Accept()
		if err != nil {
			return
		}
		defer srv.Close()
		buf := make([]byte, totalWant)
		if _, err := io.ReadFull(srv, buf); err == nil {
			doneCh <- string(buf)
		}
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	cli, sender, err := stackA.DialTCPWithSender(dialCtx, netip.AddrPortFrom(b6, 9443), packet.DialConfig{
		TCPHint: packet.TCPHintRandFlow,
	})
	if err != nil {
		t.Fatalf("DialTCPWithSender: %v", err)
	}
	defer cli.Close()

	// Inject real hello split at cut with random non-zero FlowLabels, then write fake hello
	// split identically over the original socket (which carries SYN's FlowLabel 0).
	cut := len(hello) / 2
	fakeHello := bytes.Repeat([]byte("X"), len(hello))
	initSeq := sender.Seq()
	mu.Lock()
	helloStart = initSeq
	helloEnd = initSeq + uint32(len(hello))
	rangeSet = true
	mu.Unlock()
	if err := sender.SendModifiedPacket(hello[:cut], packet.TCPHintRandFlow, 64, 1); err != nil {
		t.Fatalf("SendModifiedPacket(real part 1): %v", err)
	}
	sender.SetSeq(initSeq + uint32(cut))
	if err := sender.SendModifiedPacket(hello[cut:], packet.TCPHintRandFlow, 64, 1); err != nil {
		t.Fatalf("SendModifiedPacket(real part 2): %v", err)
	}
	sender.SetSeq(initSeq)
	time.Sleep(20 * time.Millisecond)

	if _, err := cli.Write(fakeHello[:cut]); err != nil {
		t.Fatalf("cli.Write(fake part 1): %v", err)
	}
	if _, err := cli.Write(fakeHello[cut:]); err != nil {
		t.Fatalf("cli.Write(fake part 2): %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := cli.Write(after); err != nil {
		t.Fatalf("cli.Write(after): %v", err)
	}

	select {
	case got := <-doneCh:
		if got != string(hello)+string(after) {
			t.Fatalf("server got %q, want %q", got, string(hello)+string(after))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server")
	}

	mu.Lock()
	defer mu.Unlock()
	if synFlow != 0 {
		t.Fatalf("synFlow = %#x, want 0", synFlow)
	}
	if len(realFlows) < 2 {
		t.Fatalf("expected >=2 real hello segments, got %d (%#x)", len(realFlows), realFlows)
	}
	seen := make(map[uint32]struct{})
	for _, fl := range realFlows {
		if fl == 0 || fl > 0xfffff || fl == synFlow {
			t.Fatalf("real hello segment FlowLabel = %#x, want non-zero 20-bit != %#x", fl, synFlow)
		}
		seen[fl] = struct{}{}
	}
	if len(seen) < 2 {
		t.Fatalf("expected distinct FlowLabels across real hello segments, got %#x", realFlows)
	}
	if len(fakeFlows) == 0 {
		t.Fatal("expected socket fake segments on wire")
	}
	for _, fl := range fakeFlows {
		if fl != synFlow {
			t.Fatalf("fake segment FlowLabel = %#x, want SYN FlowLabel %#x", fl, synFlow)
		}
	}
	if len(afterFlows) == 0 {
		t.Fatal("expected post-hello segment")
	}
	for _, fl := range afterFlows {
		if fl != synFlow {
			t.Fatalf("post-hello FlowLabel = %#x, want %#x", fl, synFlow)
		}
	}
}
