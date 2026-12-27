//go:build linux && bpf

package packet

import (
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func buildTestLinuxIPv4TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags byte, window uint16, ipOpts, tcpOpts []byte, fragOff uint16, proto byte) []byte {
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

func buildTestLinuxIPv6TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, flags byte, window uint16, nextHdr byte) []byte {
	pkt := make([]byte, 60)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 20)
	pkt[6] = nextHdr
	pkt[7] = 64
	copy(pkt[8:24], srcIP.To16())
	copy(pkt[24:40], dstIP.To16())

	tcp := pkt[40:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], window)
	return pkt
}

func TestBuildLinuxAFPacketSYNFilter(t *testing.T) {
	rawInsns, err := buildBPFL3SYNFilter(0)
	if err != nil {
		t.Fatalf("buildBPFL3SYNFilter(0) failed: %v", err)
	}
	insns, ok := bpf.Disassemble(rawInsns)
	if !ok {
		t.Fatal("bpf.Disassemble failed")
	}
	vm, err := bpf.NewVM(insns)
	if err != nil {
		t.Fatalf("bpf.NewVM failed: %v", err)
	}

	src4 := net.IPv4(192, 0, 2, 10)
	dst4 := net.IPv4(198, 51, 100, 20)
	src6 := net.ParseIP("2001:db8::10")
	dst6 := net.ParseIP("2001:db8::20")

	cases := []struct {
		name   string
		pkt    []byte
		accept bool
	}{
		{"ipv4 syn", buildTestLinuxIPv4TCPPacket(src4, dst4, 40000, 443, 100, 0, 0x02, 65535, nil, nil, 0, 6), true},
		{"ipv4 syn-ack with ip opts", buildTestLinuxIPv4TCPPacket(dst4, src4, 443, 40000, 500, 101, 0x12, 65535, []byte{1, 1, 1, 1}, nil, 0, 6), true},
		{"ipv4 ack only", buildTestLinuxIPv4TCPPacket(dst4, src4, 443, 40000, 501, 101, 0x10, 65535, nil, nil, 0, 6), false},
		{"ipv4 fragment", buildTestLinuxIPv4TCPPacket(dst4, src4, 443, 40000, 500, 101, 0x12, 65535, nil, nil, 0x0001, 6), false},
		{"ipv4 udp", buildTestLinuxIPv4TCPPacket(dst4, src4, 443, 40000, 500, 101, 0x02, 65535, nil, nil, 0, 17), false},
		{"ipv6 syn", buildTestLinuxIPv6TCPPacket(src6, dst6, 40001, 443, 200, 0, 0x02, 65535, 6), true},
		{"ipv6 syn-ack", buildTestLinuxIPv6TCPPacket(dst6, src6, 443, 40001, 800, 201, 0x12, 65535, 6), true},
		{"ipv6 ack only", buildTestLinuxIPv6TCPPacket(dst6, src6, 443, 40001, 801, 201, 0x10, 65535, 6), false},
		{"ipv6 udp", buildTestLinuxIPv6TCPPacket(dst6, src6, 443, 40001, 800, 201, 0x02, 65535, 17), false},
	}

	for _, tc := range cases {
		out, err := vm.Run(tc.pkt)
		if err != nil {
			t.Fatalf("%s: vm.Run failed: %v", tc.name, err)
		}
		if (out > 0) != tc.accept {
			t.Errorf("%s: accept=%v, want %v (out=%d)", tc.name, out > 0, tc.accept, out)
		}
	}
}

func TestHandleCapturedAFPacket(t *testing.T) {
	localIP := net.ParseIP("2001:db8::10")
	remoteIP := net.ParseIP("2001:db8::44")
	const (
		localPort  = 41238
		remotePort = 443
		clientISN  = uint32(82000)
		serverISN  = uint32(97000)
		clientFlow = uint32(0x2468a)
	)

	raddr := &net.TCPAddr{IP: remoteIP, Port: remotePort}
	key, waiter, ok := handshakes.register(raddr, localPort, TCPHintTTL|TCPHintSYNX2, nil)
	if !ok {
		t.Fatal("register waiter failed")
	}
	defer handshakes.unregister(key, waiter)

	var (
		sentProto atomic.Uint32
		sentIfidx atomic.Int32
		sentCount atomic.Int32
		dupFlow   atomic.Uint32
		dupTCPLen atomic.Int32
		synDone   = make(chan struct{}, 1)
	)
	sendFrame := func(to *unix.SockaddrLinklayer, payload []byte) error {
		sentProto.Store(uint32(to.Protocol))
		sentIfidx.Store(int32(to.Ifindex))
		sentCount.Add(1)
		return nil
	}
	dupSYN := func(ipLayer gopacket.NetworkLayer, rawTCP []byte) {
		if ip6, ok := ipLayer.(*layers.IPv6); ok {
			dupFlow.Store(ip6.FlowLabel)
		}
		dupTCPLen.Store(int32(len(rawTCP)))
		select {
		case synDone <- struct{}{}:
		default:
		}
	}

	gwMAC := [8]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}
	synFrom := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_IPV6),
		Ifindex:  3,
		Pkttype:  unix.PACKET_OUTGOING,
		Halen:    6,
		Addr:     gwMAC,
	}
	synPkt := buildTestLinuxIPv6TCPPacket(localIP, remoteIP, localPort, remotePort, clientISN, 0, 0x02, 64240, 6)
	binary.BigEndian.PutUint32(synPkt[0:4], (6<<28)|clientFlow)
	handleCapturedAFPacket(synPkt, synFrom, sendFrame, dupSYN)

	select {
	case <-synDone:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for AF_PACKET synx2")
	}
	if got := sentCount.Load(); got != 0 {
		t.Fatalf("synx2 unexpectedly used sendFrame %d times", got)
	}
	if got := dupFlow.Load(); got != clientFlow {
		t.Fatalf("synx2 flow label = %#x, want %#x", got, clientFlow)
	}
	if got := dupTCPLen.Load(); got < 20 {
		t.Fatalf("synx2 rawTCP len = %d, want >= 20", got)
	}

	synAckFrom := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_IPV6),
		Ifindex:  3,
		Halen:    6,
		Addr:     gwMAC,
	}
	synAckPkt := buildTestLinuxIPv6TCPPacket(remoteIP, localIP, remotePort, localPort, serverISN, clientISN+1, 0x12, 28800, 6)
	handleCapturedAFPacket(synAckPkt, synAckFrom, sendFrame, dupSYN)

	info := waiter.wait(time.Second)
	if info == nil {
		t.Fatal("waiter.wait returned nil")
	}
	ip6, ok := info.IP.(*layers.IPv6)
	if !ok || ip6.FlowLabel != clientFlow {
		t.Fatalf("FlowLabel = %#x, want %#x", ip6.FlowLabel, clientFlow)
	}
	if info.Link != nil {
		t.Fatalf("expected nil Ethernet Link for SOCK_DGRAM AF_PACKET, got %T", info.Link)
	}
	if info.sendLink == nil {
		t.Fatal("expected non-nil sendLink")
	}
	if err := info.sendLink([]byte("dummy-ip-pkt")); err != nil {
		t.Fatalf("sendLink returned error: %v", err)
	}
	if got := uint16(sentProto.Load()); got != htons(unix.ETH_P_IPV6) {
		t.Fatalf("sendLink protocol = %#x, want %#x", got, htons(unix.ETH_P_IPV6))
	}
	if got := sentIfidx.Load(); got != 3 {
		t.Fatalf("sendLink ifindex = %d, want 3", got)
	}
}
