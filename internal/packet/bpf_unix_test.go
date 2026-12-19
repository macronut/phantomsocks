//go:build (darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf

package packet

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func buildTestIPv4TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags byte, window uint16, ipOpts, tcpOpts []byte, fragOff uint16, proto byte) []byte {
	ihl := 20 + len(ipOpts)
	tcpLen := 20 + len(tcpOpts)
	totalLen := ihl + tcpLen
	pkt := make([]byte, totalLen)

	pkt[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], fragOff)
	pkt[8] = 64
	pkt[9] = proto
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
	binary.BigEndian.PutUint16(tcp[14:16], window)
	copy(tcp[20:], tcpOpts)
	return pkt
}

func buildTestIPv6TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags byte, window uint16, tcpOpts []byte, nextHdr byte) []byte {
	tcpLen := 20 + len(tcpOpts)
	pkt := make([]byte, 40+tcpLen)

	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
	pkt[6] = nextHdr
	pkt[7] = 64
	copy(pkt[8:24], srcIP.To16())
	copy(pkt[24:40], dstIP.To16())

	tcp := pkt[40:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = byte(tcpLen/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], window)
	copy(tcp[20:], tcpOpts)
	return pkt
}

func wrapLinkFrame(dlt int, isIPv6 bool, ipPkt []byte) []byte {
	switch dlt {
	case unix.DLT_EN10MB:
		frame := make([]byte, 14+len(ipPkt))
		if isIPv6 {
			binary.BigEndian.PutUint16(frame[12:14], 0x86dd)
		} else {
			binary.BigEndian.PutUint16(frame[12:14], 0x0800)
		}
		copy(frame[14:], ipPkt)
		return frame
	case unix.DLT_NULL, unix.DLT_LOOP:
		frame := make([]byte, 4+len(ipPkt))
		if isIPv6 {
			binary.NativeEndian.PutUint32(frame[0:4], uint32(unix.AF_INET6))
		} else {
			binary.NativeEndian.PutUint32(frame[0:4], uint32(unix.AF_INET))
		}
		copy(frame[4:], ipPkt)
		return frame
	case unix.DLT_RAW:
		return append([]byte(nil), ipPkt...)
	default:
		panic("unexpected DLT")
	}
}

func buildTimestampOption(tsVal, tsEcr uint32) []byte {
	// 2 NOPs + Timestamps option (kind=8, len=10) = 12 bytes.
	opt := make([]byte, 12)
	opt[0] = 1
	opt[1] = 1
	opt[2] = uint8(layers.TCPOptionKindTimestamps)
	opt[3] = 10
	binary.BigEndian.PutUint32(opt[4:8], tsVal)
	binary.BigEndian.PutUint32(opt[8:12], tsEcr)
	return opt
}

func TestBuildBPFSYNFilter(t *testing.T) {
	if _, err := buildBPFSYNFilter(9999); err == nil {
		t.Fatal("expected error for unsupported DLT")
	}

	src4 := net.IPv4(192, 0, 2, 10)
	dst4 := net.IPv4(198, 51, 100, 20)
	src6 := net.ParseIP("2001:db8::10")
	dst6 := net.ParseIP("2001:db8::20")

	dlts := []struct {
		name string
		dlt  int
	}{
		{"EN10MB", unix.DLT_EN10MB},
		{"NULL", unix.DLT_NULL},
		{"LOOP", unix.DLT_LOOP},
		{"RAW", unix.DLT_RAW},
	}

	for _, d := range dlts {
		t.Run(d.name, func(t *testing.T) {
			rawInsns, err := buildBPFSYNFilter(d.dlt)
			if err != nil {
				t.Fatalf("buildBPFSYNFilter(%d) failed: %v", d.dlt, err)
			}
			insns, ok := bpf.Disassemble(rawInsns)
			if !ok {
				t.Fatal("bpf.Disassemble failed")
			}
			vm, err := bpf.NewVM(insns)
			if err != nil {
				t.Fatalf("bpf.NewVM failed: %v", err)
			}

			cases := []struct {
				name   string
				frame  []byte
				accept bool
			}{
				{
					name:   "ipv4 syn",
					frame:  wrapLinkFrame(d.dlt, false, buildTestIPv4TCPPacket(src4, dst4, 40000, 443, 100, 0, 0x02, 65535, nil, nil, 0, 6)),
					accept: true,
				},
				{
					name:   "ipv4 syn-ack",
					frame:  wrapLinkFrame(d.dlt, false, buildTestIPv4TCPPacket(dst4, src4, 443, 40000, 500, 101, 0x12, 65535, nil, nil, 0x4000, 6)),
					accept: true,
				},
				{
					name:   "ipv4 syn-ack with ip options",
					frame:  wrapLinkFrame(d.dlt, false, buildTestIPv4TCPPacket(dst4, src4, 443, 40000, 500, 101, 0x12, 65535, []byte{1, 1, 1, 1}, nil, 0, 6)),
					accept: true,
				},
				{
					name:   "ipv4 ack only",
					frame:  wrapLinkFrame(d.dlt, false, buildTestIPv4TCPPacket(dst4, src4, 443, 40000, 501, 101, 0x10, 65535, nil, nil, 0, 6)),
					accept: false,
				},
				{
					name:   "ipv4 non-first fragment",
					frame:  wrapLinkFrame(d.dlt, false, buildTestIPv4TCPPacket(dst4, src4, 443, 40000, 500, 101, 0x12, 65535, nil, nil, 0x0001, 6)),
					accept: false,
				},
				{
					name:   "ipv4 udp",
					frame:  wrapLinkFrame(d.dlt, false, buildTestIPv4TCPPacket(dst4, src4, 443, 40000, 500, 101, 0x02, 65535, nil, nil, 0, 17)),
					accept: false,
				},
				{
					name:   "ipv6 syn",
					frame:  wrapLinkFrame(d.dlt, true, buildTestIPv6TCPPacket(src6, dst6, 40001, 443, 200, 0, 0x02, 65535, nil, 6)),
					accept: true,
				},
				{
					name:   "ipv6 syn-ack",
					frame:  wrapLinkFrame(d.dlt, true, buildTestIPv6TCPPacket(dst6, src6, 443, 40001, 800, 201, 0x12, 65535, nil, 6)),
					accept: true,
				},
				{
					name:   "ipv6 ack only",
					frame:  wrapLinkFrame(d.dlt, true, buildTestIPv6TCPPacket(dst6, src6, 443, 40001, 801, 201, 0x10, 65535, nil, 6)),
					accept: false,
				},
				{
					name:   "ipv6 udp",
					frame:  wrapLinkFrame(d.dlt, true, buildTestIPv6TCPPacket(dst6, src6, 443, 40001, 800, 201, 0x02, 65535, nil, 17)),
					accept: false,
				},
			}

			for _, tc := range cases {
				out, err := vm.Run(tc.frame)
				if err != nil {
					t.Fatalf("%s: vm.Run failed: %v", tc.name, err)
				}
				got := out > 0
				if got != tc.accept {
					t.Errorf("%s: accept=%v, want %v (out=%d)", tc.name, got, tc.accept, out)
				}
			}
		})
	}
}

func appendBPFRecord(buf []byte, hdrLen int, payload []byte) []byte {
	start := len(buf)
	step := bpfWordAlign(hdrLen + len(payload))
	buf = append(buf, make([]byte, step)...)
	hdr := (*unix.BpfHdr)(unsafe.Pointer(&buf[start]))
	hdr.Hdrlen = uint16(hdrLen)
	hdr.Caplen = uint32(len(payload))
	hdr.Datalen = uint32(len(payload))
	copy(buf[start+hdrLen:], payload)
	return buf
}

func TestParseBPFBuffer(t *testing.T) {
	first := []byte("first-frame-123")
	second := []byte("second-frame")
	minHdrLen := int(unsafe.Offsetof(unix.BpfHdr{}.Hdrlen) + unsafe.Sizeof(unix.BpfHdr{}.Hdrlen))

	var buf []byte
	buf = appendBPFRecord(buf, minHdrLen, first)
	buf = appendBPFRecord(buf, unix.SizeofBpfHdr, second)

	var got [][]byte
	parseBPFBuffer(buf, func(frame []byte) {
		got = append(got, append([]byte(nil), frame...))
	})

	if len(got) != 2 {
		t.Fatalf("parsed %d frames, want 2", len(got))
	}
	if !bytes.Equal(got[0], first) {
		t.Fatalf("frame[0] = %q, want %q", got[0], first)
	}
	if !bytes.Equal(got[1], second) {
		t.Fatalf("frame[1] = %q, want %q", got[1], second)
	}

	// Truncated trailing bytes should stop cleanly without panicking.
	var truncated [][]byte
	parseBPFBuffer(buf[:len(buf)-5], func(frame []byte) {
		truncated = append(truncated, append([]byte(nil), frame...))
	})
	if len(truncated) != 1 || !bytes.Equal(truncated[0], first) {
		t.Fatalf("expected 1 frame from truncated buffer, got %d", len(truncated))
	}
}

func TestHandleCapturedBPFFrameIPv4AndIPv6(t *testing.T) {
	t.Run("ipv4 syn+synx2+synack", func(t *testing.T) {
		localIP := net.IPv4(192, 0, 2, 10)
		remoteIP := net.IPv4(198, 51, 100, 44)
		const (
			localPort  = 41234
			remotePort = 443
			clientISN  = uint32(10000)
			serverISN  = uint32(50000)
			clientWin  = uint16(64240)
			clientTS   = uint32(0x55667788)
			serverTS   = uint32(0x11223344)
		)
		raddr := &net.TCPAddr{IP: remoteIP, Port: remotePort}
		key, waiter, ok := handshakes.register(raddr, localPort, TCPHintTTL|TCPHintWTIME|TCPHintSYNX2, nil)
		if !ok {
			t.Fatal("register IPv4 waiter failed")
		}
		defer handshakes.unregister(key, waiter)

		var dupCount atomic.Int32
		dupDone := make(chan struct{}, 2)
		dupSYN := func(ip gopacket.NetworkLayer, rawTCP []byte) {
			dupCount.Add(1)
			dupDone <- struct{}{}
		}

		synFrame := wrapLinkFrame(unix.DLT_EN10MB, false, buildTestIPv4TCPPacket(
			localIP, remoteIP, localPort, remotePort, clientISN, 0, 0x02, clientWin, nil, buildTimestampOption(clientTS, 0), 0, 6,
		))
		handleCapturedBPFFrame(unix.DLT_EN10MB, synFrame, nil, dupSYN)
		// Second identical SYN (as echoed back by BPF) must be deduplicated.
		handleCapturedBPFFrame(unix.DLT_EN10MB, synFrame, nil, dupSYN)

		select {
		case <-dupDone:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for SYNX2 duplicate")
		}
		if got := dupCount.Load(); got != 1 {
			t.Fatalf("dupSYN called %d times, want 1", got)
		}

		synAckFrame := wrapLinkFrame(unix.DLT_EN10MB, false, buildTestIPv4TCPPacket(
			remoteIP, localIP, remotePort, localPort, serverISN, clientISN+1, 0x12, 29200, nil, buildTimestampOption(serverTS, clientTS), 0x4000, 6,
		))
		handleCapturedBPFFrame(unix.DLT_EN10MB, synAckFrame, nil, dupSYN)

		info := waiter.wait(time.Second)
		if info == nil {
			t.Fatal("waiter.wait returned nil")
		}
		ip4, ok := info.IP.(*layers.IPv4)
		if !ok || !ip4.SrcIP.Equal(localIP) || !ip4.DstIP.Equal(remoteIP) {
			t.Fatalf("unexpected IPv4 layer: %+v", info.IP)
		}
		if info.TCP.SrcPort != localPort || info.TCP.DstPort != remotePort {
			t.Fatalf("unexpected ports: %d -> %d", info.TCP.SrcPort, info.TCP.DstPort)
		}
		if info.TCP.Seq != clientISN || info.TCP.Ack != serverISN+1 {
			t.Fatalf("unexpected seq/ack: seq=%d ack=%d, want seq=%d ack=%d", info.TCP.Seq, info.TCP.Ack, clientISN, serverISN+1)
		}
		if info.TCP.Window != clientWin {
			t.Fatalf("window = %d, want %d", info.TCP.Window, clientWin)
		}
		if len(info.TCP.Options) != 1 || info.TCP.Options[0].OptionType != layers.TCPOptionKindTimestamps {
			t.Fatalf("expected timestamp option, got %+v", info.TCP.Options)
		}
		gotTSVal := binary.BigEndian.Uint32(info.TCP.Options[0].OptionData[:4])
		gotTSEcr := binary.BigEndian.Uint32(info.TCP.Options[0].OptionData[4:8])
		if gotTSVal != clientTS-staleTimestampDelta || gotTSEcr != serverTS {
			t.Fatalf("unexpected timestamps: tsVal=%#x tsEcr=%#x", gotTSVal, gotTSEcr)
		}
	})

	t.Run("ipv6 syn-ack on DLT_NULL without prior syn", func(t *testing.T) {
		localIP := net.ParseIP("2001:db8::10")
		remoteIP := net.ParseIP("2001:db8::44")
		const (
			localPort  = 41235
			remotePort = 443
			clientISN  = uint32(70000)
			serverISN  = uint32(90000)
		)
		raddr := &net.TCPAddr{IP: remoteIP, Port: remotePort}
		key, waiter, ok := handshakes.register(raddr, localPort, TCPHintTTL, nil)
		if !ok {
			t.Fatal("register IPv6 waiter failed")
		}
		defer handshakes.unregister(key, waiter)

		synAckFrame := wrapLinkFrame(unix.DLT_NULL, true, buildTestIPv6TCPPacket(
			remoteIP, localIP, remotePort, localPort, serverISN, clientISN+1, 0x12, 28800, nil, 6,
		))
		handleCapturedBPFFrame(unix.DLT_NULL, synAckFrame, nil, nil)

		info := waiter.wait(time.Second)
		if info == nil {
			t.Fatal("waiter.wait returned nil for IPv6")
		}
		ip6, ok := info.IP.(*layers.IPv6)
		if !ok || !ip6.SrcIP.Equal(localIP) || !ip6.DstIP.Equal(remoteIP) {
			t.Fatalf("unexpected IPv6 layer: %+v", info.IP)
		}
		if info.TCP.Seq != clientISN || info.TCP.Ack != serverISN+1 {
			t.Fatalf("unexpected IPv6 seq/ack: seq=%d ack=%d", info.TCP.Seq, info.TCP.Ack)
		}
		if info.TCP.Window != defaultTCPWindow {
			t.Fatalf("window = %d, want default %d", info.TCP.Window, defaultTCPWindow)
		}
	})

	t.Run("ipv6 syn+synack preserves client flowlabel", func(t *testing.T) {
		localIP := net.ParseIP("2001:db8::10")
		remoteIP := net.ParseIP("2001:db8::44")
		const (
			localPort  = 41236
			remotePort = 443
			clientISN  = uint32(80000)
			serverISN  = uint32(95000)
			clientFlow = uint32(0xabcde)
			serverFlow = uint32(0x11111)
		)
		raddr := &net.TCPAddr{IP: remoteIP, Port: remotePort}
		key, waiter, ok := handshakes.register(raddr, localPort, TCPHintTTL, nil)
		if !ok {
			t.Fatal("register IPv6 waiter failed")
		}
		defer handshakes.unregister(key, waiter)

		synPkt := buildTestIPv6TCPPacket(localIP, remoteIP, localPort, remotePort, clientISN, 0, 0x02, 64240, nil, 6)
		binary.BigEndian.PutUint32(synPkt[0:4], (6<<28)|clientFlow)
		handleCapturedBPFFrame(unix.DLT_EN10MB, wrapLinkFrame(unix.DLT_EN10MB, true, synPkt), nil, nil)

		synAckPkt := buildTestIPv6TCPPacket(remoteIP, localIP, remotePort, localPort, serverISN, clientISN+1, 0x12, 28800, nil, 6)
		binary.BigEndian.PutUint32(synAckPkt[0:4], (6<<28)|serverFlow)
		handleCapturedBPFFrame(unix.DLT_EN10MB, wrapLinkFrame(unix.DLT_EN10MB, true, synAckPkt), nil, nil)

		info := waiter.wait(time.Second)
		if info == nil {
			t.Fatal("waiter.wait returned nil")
		}
		ip6, ok := info.IP.(*layers.IPv6)
		if !ok || ip6.FlowLabel != clientFlow {
			t.Fatalf("FlowLabel = %#x, want %#x (must not use server FlowLabel %#x)", ip6.FlowLabel, clientFlow, serverFlow)
		}
	})

	t.Run("ipv6 DLT_EN10MB writeFrame attaches inverted ethernet link and handles synx2", func(t *testing.T) {
		localIP := net.ParseIP("2001:db8::10")
		remoteIP := net.ParseIP("2001:db8::44")
		const (
			localPort  = 41237
			remotePort = 443
			clientISN  = uint32(81000)
			serverISN  = uint32(96000)
			clientFlow = uint32(0x13579)
		)
		raddr := &net.TCPAddr{IP: remoteIP, Port: remotePort}
		key, waiter, ok := handshakes.register(raddr, localPort, TCPHintTTL|TCPHintSYNX2, nil)
		if !ok {
			t.Fatal("register IPv6 waiter failed")
		}
		defer handshakes.unregister(key, waiter)

		var (
			wroteSYN atomic.Bool
			synDone  = make(chan struct{}, 1)
		)
		writeFrame := func(raw []byte) error {
			wroteSYN.Store(true)
			select {
			case synDone <- struct{}{}:
			default:
			}
			return nil
		}

		synFrame := wrapLinkFrame(unix.DLT_EN10MB, true, buildTestIPv6TCPPacket(
			localIP, remoteIP, localPort, remotePort, clientISN, 0, 0x02, 64240, nil, 6,
		))
		copy(synFrame[0:6], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
		copy(synFrame[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
		binary.BigEndian.PutUint32(synFrame[14:18], (6<<28)|clientFlow)
		handleCapturedBPFFrame(unix.DLT_EN10MB, synFrame, writeFrame, nil)

		select {
		case <-synDone:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for writeFrame synx2")
		}
		if !wroteSYN.Load() {
			t.Fatal("expected writeFrame to be called for synx2")
		}

		synAckFrame := wrapLinkFrame(unix.DLT_EN10MB, true, buildTestIPv6TCPPacket(
			remoteIP, localIP, remotePort, localPort, serverISN, clientISN+1, 0x12, 28800, nil, 6,
		))
		copy(synAckFrame[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
		copy(synAckFrame[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
		handleCapturedBPFFrame(unix.DLT_EN10MB, synAckFrame, writeFrame, nil)

		info := waiter.wait(time.Second)
		if info == nil {
			t.Fatal("waiter.wait returned nil")
		}
		eth, ok := info.Link.(*layers.Ethernet)
		if !ok || eth == nil {
			t.Fatalf("expected *layers.Ethernet link, got %T", info.Link)
		}
		if !bytes.Equal(eth.SrcMAC, []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}) || !bytes.Equal(eth.DstMAC, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}) {
			t.Fatalf("unexpected inverted MACs: src=%x dst=%x", eth.SrcMAC, eth.DstMAC)
		}
		if info.sendLink == nil {
			t.Fatal("expected non-nil sendLink")
		}
	})
}
