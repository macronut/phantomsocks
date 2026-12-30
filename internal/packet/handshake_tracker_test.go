//go:build pcap || windivert || ((linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf)

package packet

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
)

func buildRawIPv4SYN(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags byte, win uint16, ipOpts, tcpOpts []byte, fragOff uint16) []byte {
	ihl := 20 + len(ipOpts)
	tcpLen := 20 + len(tcpOpts)
	totalLen := ihl + tcpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], fragOff)
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())
	copy(pkt[20:ihl], ipOpts)

	tcp := pkt[ihl:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = byte(tcpLen/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], win)
	copy(tcp[20:], tcpOpts)
	return pkt
}

func TestHandshakeTrackerMatchingAndOneShot(t *testing.T) {
	var tracker handshakeTracker

	dst4 := &net.TCPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}
	key4, w4, ok := tracker.register(dst4, 51234, TCPHintTFO|TCPHintSYNX2, []byte("hello-v4"))
	if !ok || w4 == nil {
		t.Fatal("register IPv4 waiter failed")
	}
	defer tracker.unregister(key4, w4)

	// Mismatched remote IP, remote port, or local port must not match.
	wrongIP, _ := makeHandshakeKey(net.IPv4(8, 8, 8, 8), 443, 51234)
	if got := tracker.lookup(wrongIP); got != nil {
		t.Fatalf("matched wrong remote IP: %+v", got)
	}
	wrongRPort, _ := makeHandshakeKey(dst4.IP, 80, 51234)
	if got := tracker.lookup(wrongRPort); got != nil {
		t.Fatalf("matched wrong remote port: %+v", got)
	}
	wrongLPort, _ := makeHandshakeKey(dst4.IP, 443, 51235)
	if got := tracker.lookup(wrongLPort); got != nil {
		t.Fatalf("matched wrong local port: %+v", got)
	}

	// Exact match delivers TFO payload consistently across initial and retransmitted SYNs.
	got := tracker.lookup(key4)
	if got != w4 {
		t.Fatalf("lookup returned %p, want %p", got, w4)
	}
	const origSeq = uint32(10000)
	hint, doSYNX2, payload, isTFO := got.recordSYN(origSeq, 64240, 0x12345)
	if hint != TCPHintTFO|TCPHintSYNX2 || doSYNX2 || !isTFO || !bytes.Equal(payload, []byte("hello-v4")) {
		t.Fatalf("first TFO recordSYN unexpected: hint=%#x synx2=%v isTFO=%v payload=%q", hint, doSYNX2, isTFO, payload)
	}
	// Retransmitted SYN must preserve the same TFO payload and original sequence number.
	_, _, payloadAgain, isTFOAgain := got.recordSYN(origSeq, 64240, 0x12345)
	if !isTFOAgain || !bytes.Equal(payloadAgain, []byte("hello-v4")) {
		t.Fatalf("retransmitted TFO recordSYN unexpected: isTFO=%v payload=%q", isTFOAgain, payloadAgain)
	}
	got.recordTFOSent(uint32(len(payload)))
	_, win, flowLabel, accepted, rejected, abort := got.evaluateSYNACK(origSeq+1, false)
	if win != 64240 || flowLabel != 0x12345 || !accepted || rejected || abort != nil {
		t.Fatalf("accepted TFO evaluateSYNACK = (win=%d, flow=%#x, accepted=%v, rejected=%v, abort=%v)", win, flowLabel, accepted, rejected, abort != nil)
	}
	if acc, rej, cookieRcv := got.tfoOutcome(); !acc || rej || cookieRcv {
		t.Fatalf("tfoOutcome = (%v, %v, %v), want (true, false, false)", acc, rej, cookieRcv)
	}

	// Rejected TFO SYN-ACK (server ignored SYN data and returned a rotated cookie) must reject and return abort.
	keyRej, wRej, ok := tracker.register(dst4, 51236, TCPHintTFO, []byte("hello-rej"))
	if !ok {
		t.Fatal("register rejected-TFO waiter failed")
	}
	defer tracker.unregister(keyRej, wRej)
	aborted := false
	wRej.setAbort(func() { aborted = true })
	wRej.recordSYN(20000, 65535, 0)
	wRej.recordTFOSent(9)
	_, _, _, accepted, rejected, abort = wRej.evaluateSYNACK(20000-9+1, true)
	if accepted || !rejected || abort == nil {
		t.Fatalf("rejected TFO evaluateSYNACK = (accepted=%v, rejected=%v, abort=%v), want (false, true, non-nil)", accepted, rejected, abort != nil)
	}
	abort()
	if !aborted {
		t.Fatal("expected abort callback to fire")
	}
	if acc, rej, cookieRcv := wRej.tfoOutcome(); acc || !rej || !cookieRcv {
		t.Fatalf("rejected tfoOutcome = (%v, %v, %v), want (false, true, true)", acc, rej, cookieRcv)
	}

	// Cookie-request priming (sentLen=0) should record cookieReceived without marking accepted or rejected.
	keyPrime, wPrime, ok := tracker.register(dst4, 51237, TCPHintTFO, nil)
	if !ok {
		t.Fatal("register prime waiter failed")
	}
	defer tracker.unregister(keyPrime, wPrime)
	wPrime.recordSYN(30000, 65535, 0)
	wPrime.recordTFOSent(0)
	_, _, _, accepted, rejected, abort = wPrime.evaluateSYNACK(30001, true)
	if accepted || rejected || abort != nil {
		t.Fatalf("priming evaluateSYNACK = (accepted=%v, rejected=%v, abort=%v), want (false, false, nil)", accepted, rejected, abort != nil)
	}
	if acc, rej, cookieRcv := wPrime.tfoOutcome(); acc || rej || !cookieRcv {
		t.Fatalf("priming tfoOutcome = (%v, %v, %v), want (false, false, true)", acc, rej, cookieRcv)
	}

	// Non-TFO SYNX2 triggers once and deduplicates subsequent SYNs.
	keySYNX2, wSYNX2, ok := tracker.register(dst4, 51235, TCPHintTTL|TCPHintSYNX2, nil)
	if !ok {
		t.Fatal("register SYNX2 waiter failed")
	}
	defer tracker.unregister(keySYNX2, wSYNX2)
	_, doSYNX2, _, isTFO = wSYNX2.recordSYN(40000, 32000, 0)
	if !doSYNX2 || isTFO {
		t.Fatalf("first non-TFO SYNX2 = (doSYNX2=%v, isTFO=%v), want (true, false)", doSYNX2, isTFO)
	}
	_, doSYNX2Again, _, _ := wSYNX2.recordSYN(40000, 32000, 0)
	if doSYNX2Again {
		t.Fatal("expected SYNX2 one-shot deduplication")
	}

	// IPv6 entry on the same local port is tracked independently.
	dst6 := &net.TCPAddr{IP: net.ParseIP("2606:4700:4700::1111"), Port: 443}
	key6, w6, ok := tracker.register(dst6, 51234, TCPHintTTL, nil)
	if !ok {
		t.Fatal("register IPv6 waiter failed")
	}
	defer tracker.unregister(key6, w6)
	if tracker.lookup(key6) != w6 || tracker.lookup(key4) != w4 {
		t.Fatal("IPv4 and IPv6 waiters collided on the same local port")
	}

	// Unregistering an older waiter after port reuse must not remove the replacement.
	_, wNew, ok := tracker.register(dst4, 51234, TCPHintTTL, nil)
	if !ok {
		t.Fatal("re-register waiter failed")
	}
	tracker.unregister(key4, w4)
	if tracker.lookup(key4) != wNew {
		t.Fatal("unregistering stale waiter deleted newer waiter")
	}
	tracker.unregister(key4, wNew)
	if tracker.lookup(key4) != nil {
		t.Fatal("expected waiter to be removed after unregister")
	}
}

func TestHandshakeTrackerMonitorsAndWaitFastPath(t *testing.T) {
	var tracker handshakeTracker
	if tracker.hasActiveMonitors() {
		t.Fatal("expected no active monitors initially")
	}
	tracker.addMonitor()
	if !tracker.hasActiveMonitors() {
		t.Fatal("expected active monitor after addMonitor")
	}
	tracker.removeMonitor()
	if tracker.hasActiveMonitors() {
		t.Fatal("expected no active monitors after removeMonitor")
	}

	w := &handshakeWaiter{ch: make(chan *ConnectionInfo, 1)}
	want := &ConnectionInfo{TCP: layers.TCP{Seq: 123, Ack: 456}}
	w.deliver(want)
	if got := w.wait(time.Second); got != want {
		t.Fatalf("fast-path wait returned %+v, want %+v", got, want)
	}
	if got := w.wait(0); got != nil {
		t.Fatalf("empty zero-timeout wait returned %+v, want nil", got)
	}
}

func TestParseCapturedIPTCPAndOptions(t *testing.T) {
	src := net.IPv4(198, 51, 100, 10)
	dst := net.IPv4(192, 0, 2, 20)
	// NOP, NOP, Timestamps (kind=8, len=10), TFO cookie (kind=34, len=10), NOP, NOP (24 bytes, 4-byte aligned)
	opts := []byte{
		1, 1,
		8, 10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		34, 10, 0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04,
		1, 1,
	}
	raw := buildRawIPv4SYN(src, dst, 443, 55000, 9000, 1001, 0x12, 29200, nil, opts, 0x4000)
	// Append trailing Ethernet padding to ensure totalLen trimming works.
	padded := append(append([]byte(nil), raw...), 0, 0, 0, 0)

	pkt, ok := parseCapturedIPTCP(padded)
	if !ok {
		t.Fatal("parseCapturedIPTCP failed on valid SYN-ACK")
	}
	if !pkt.synAck || pkt.srcPort != 443 || pkt.dstPort != 55000 || pkt.seq != 9000 || pkt.ack != 1001 {
		t.Fatalf("unexpected parsed packet: %+v", pkt)
	}

	_, _, _, cookie := parseTCPOptions(pkt.tcpOpts)
	hasCookie := len(cookie) > 0
	if !hasCookie || !bytes.Equal(cookie, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04}) {
		t.Fatalf("unexpected TFO cookie: has=%v cookie=%x", hasCookie, cookie)
	}

	eth := make([]byte, 14)
	copy(eth[0:6], []byte{1, 2, 3, 4, 5, 6})
	copy(eth[6:12], []byte{7, 8, 9, 10, 11, 12})
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	link := invertEthernetHeader(eth)

	info := pkt.buildClientConnInfo(65535, 0, 64, 64, link, nil)
	if info.TCP.SrcPort != 55000 || info.TCP.DstPort != 443 || info.TCP.Seq != 1000 || info.TCP.Ack != 9001 || info.TCP.Window != 65535 {
		t.Fatalf("unexpected ConnectionInfo TCP: %+v", info.TCP)
	}
	if len(info.TCP.Options) != 1 || info.TCP.Options[0].OptionType != layers.TCPOptionKindTimestamps {
		t.Fatalf("expected stale timestamp option, got %+v", info.TCP.Options)
	}
	gotTSVal := binary.BigEndian.Uint32(info.TCP.Options[0].OptionData[:4])
	gotTSEcr := binary.BigEndian.Uint32(info.TCP.Options[0].OptionData[4:8])
	if gotTSVal != 0x55667788-staleTimestampDelta || gotTSEcr != 0x11223344 {
		t.Fatalf("unexpected stale timestamp: tsVal=%#x tsEcr=%#x", gotTSVal, gotTSEcr)
	}
	if !bytes.Equal(link.SrcMAC, []byte{1, 2, 3, 4, 5, 6}) || !bytes.Equal(link.DstMAC, []byte{7, 8, 9, 10, 11, 12}) {
		t.Fatalf("unexpected inverted Ethernet MACs: %+v", link)
	}

	// Unmatched lookup on hot path must perform zero heap allocations.
	var emptyTracker handshakeTracker
	allocs := testing.AllocsPerRun(100, func() {
		p, ok := parseCapturedIPTCP(padded)
		if !ok {
			t.Fatal("parse failed")
		}
		if emptyTracker.lookup(p.handshakeKey()) != nil {
			t.Fatal("unexpected match")
		}
	})
	if allocs != 0 {
		t.Fatalf("unmatched hot path allocated %.1f times/op, want 0", allocs)
	}
}
