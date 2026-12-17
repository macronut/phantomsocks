//go:build darwin && rawsocket && !bpf

package packet

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"github.com/google/gopacket/layers"
)

func buildTestDarwinPCB64Entry(
	localIP, remoteIP netip.Addr,
	localPort, remotePort uint16,
	tState int32,
	tFlags uint32,
	sndNxt, rcvNxt, rcvWnd uint32,
	rcvScale uint8,
	tsRecent uint32,
) []byte {
	entry := make([]byte, darwinXTcpCb64Size)
	binary.NativeEndian.PutUint32(entry[darwinOffXtLen:darwinOffXtLen+4], darwinXTcpCb64Size)
	binary.BigEndian.PutUint16(entry[darwinOffInpFPort:darwinOffInpFPort+2], remotePort)
	binary.BigEndian.PutUint16(entry[darwinOffInpLPort:darwinOffInpLPort+2], localPort)
	if localIP.Is6() {
		entry[darwinOffInpVFlag] = darwinInpVFlagIPv6
		l16 := localIP.As16()
		f16 := remoteIP.As16()
		copy(entry[darwinOffInpLAddr6:darwinOffInpLAddr6+16], l16[:])
		copy(entry[darwinOffInpFAddr6:darwinOffInpFAddr6+16], f16[:])
	} else {
		entry[darwinOffInpVFlag] = darwinInpVFlagIPv4
		l4 := localIP.As4()
		f4 := remoteIP.As4()
		copy(entry[darwinOffInpLAddr4:darwinOffInpLAddr4+4], l4[:])
		copy(entry[darwinOffInpFAddr4:darwinOffInpFAddr4+4], f4[:])
	}
	binary.NativeEndian.PutUint32(entry[darwinOffTState:darwinOffTState+4], uint32(tState))
	binary.NativeEndian.PutUint32(entry[darwinOffTFlags:darwinOffTFlags+4], tFlags)
	binary.NativeEndian.PutUint32(entry[darwinOffSndNxt:darwinOffSndNxt+4], sndNxt)
	binary.NativeEndian.PutUint32(entry[darwinOffRcvNxt:darwinOffRcvNxt+4], rcvNxt)
	binary.NativeEndian.PutUint32(entry[darwinOffRcvWnd:darwinOffRcvWnd+4], rcvWnd)
	entry[darwinOffRcvScale] = rcvScale
	binary.NativeEndian.PutUint32(entry[darwinOffTsRecent:darwinOffTsRecent+4], tsRecent)
	return entry
}

func buildTestDarwinPCBList64(entries ...[]byte) []byte {
	hdr := make([]byte, darwinXInpGenSize)
	binary.NativeEndian.PutUint32(hdr[:4], darwinXInpGenSize)
	buf := append([]byte(nil), hdr...)
	for _, e := range entries {
		buf = append(buf, e...)
	}
	buf = append(buf, hdr...)
	return buf
}

func TestFindDarwinTCPPCB64(t *testing.T) {
	l4 := netip.MustParseAddr("192.0.2.10")
	r4 := netip.MustParseAddr("198.51.100.20")
	timeWait4 := buildTestDarwinPCB64Entry(l4, r4, 51234, 443, darwinTCPStateTimeWait, 0, 111, 222, 65535, 0, 0)
	estab4 := buildTestDarwinPCB64Entry(l4, r4, 51234, 443, int32(tcpStateEstablished), darwinTFRcvdTstmp, 1001, 2001, 405696, 6, 987654)

	// KAME embeds the interface scope ID in bytes [2:4] of fe80:: addresses.
	l6Kernel := netip.AddrFrom16([16]byte{0xfe, 0x80, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	l6Clean := netip.MustParseAddr("fe80::1")
	r6 := netip.MustParseAddr("fe80::2")
	estab6 := buildTestDarwinPCB64Entry(l6Kernel, r6, 52000, 853, int32(tcpStateEstablished), 0, 3001, 4001, 131072, 4, 0)

	buf := buildTestDarwinPCBList64(timeWait4, estab4, estab6)

	pcb4, ok := findDarwinTCPPCB64(buf, netip.AddrPortFrom(l4, 51234), netip.AddrPortFrom(r4, 443))
	if !ok {
		t.Fatal("expected IPv4 ESTABLISHED PCB match")
	}
	if pcb4.sndNxt != 1001 || pcb4.rcvNxt != 2001 || pcb4.window() != 405696>>6 || pcb4.tsRecent != 987654 {
		t.Fatalf("unexpected pcb4: %+v", pcb4)
	}

	pcb6, ok := findDarwinTCPPCB64(buf, netip.AddrPortFrom(l6Clean, 52000), netip.AddrPortFrom(r6, 853))
	if !ok {
		t.Fatal("expected IPv6 ESTABLISHED PCB match with embedded scope normalization")
	}
	if pcb6.sndNxt != 3001 || pcb6.rcvNxt != 4001 || pcb6.window() != 131072>>4 {
		t.Fatalf("unexpected pcb6: %+v", pcb6)
	}
}

func TestDarwinRawBackendDialConnInfo(t *testing.T) {
	if Current().Name() != "rawsocket" {
		t.Fatalf("Current().Name() = %q, want rawsocket", Current().Name())
	}
	if _, hasSYNX2 := Current().Hints()["synx2"]; hasSYNX2 {
		t.Fatal("macOS pcblist64 rawsocket backend should not advertise synx2")
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()

	type acceptedResult struct {
		conn net.Conn
		err  error
	}
	acceptCh := make(chan acceptedResult, 1)
	go func() {
		c, err := ln.Accept()
		acceptCh <- acceptedResult{conn: c, err: err}
	}()

	raddr := ln.Addr().(*net.TCPAddr)
	clientConn, info, err := Current().DialConnInfo(nil, raddr, DialConfig{Timeout: 2000}, nil)
	if err != nil {
		t.Fatalf("DialConnInfo: %v", err)
	}
	defer clientConn.Close()

	res := <-acceptCh
	if res.err != nil {
		t.Fatalf("Accept: %v", res.err)
	}
	defer res.conn.Close()

	if info == nil {
		t.Fatal("expected non-nil ConnectionInfo")
	}
	if info.TCP.DstPort != layers.TCPPort(raddr.Port) {
		t.Fatalf("DstPort = %d, want %d", info.TCP.DstPort, raddr.Port)
	}

	serverPCB, err := lookupDarwinTCPPCB64(res.conn.LocalAddr().(*net.TCPAddr), res.conn.RemoteAddr().(*net.TCPAddr))
	if err != nil {
		t.Fatalf("lookupDarwinTCPPCB64(server): %v", err)
	}
	if info.TCP.Seq+1 != serverPCB.rcvNxt {
		t.Fatalf("client Seq+1 (%d) != server rcv_nxt (%d)", info.TCP.Seq+1, serverPCB.rcvNxt)
	}
	if info.TCP.Ack != serverPCB.sndNxt {
		t.Fatalf("client Ack (%d) != server snd_nxt (%d)", info.TCP.Ack, serverPCB.sndNxt)
	}
}

func TestDarwinRawBackendIPv6ZeroFlowLabel(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			var b [1]byte
			_, _ = c.Read(b[:])
		}
	}()

	raddr := ln.Addr().(*net.TCPAddr)
	conn, info, err := Current().DialConnInfo(nil, raddr, DialConfig{Timeout: 2000}, nil)
	if err != nil {
		t.Fatalf("DialConnInfo(ipv6): %v", err)
	}
	defer conn.Close()

	ip6, ok := info.IP.(*layers.IPv6)
	if !ok {
		t.Fatalf("expected *layers.IPv6, got %T", info.IP)
	}
	if ip6.FlowLabel != 0 {
		t.Fatalf("injected FlowLabel = %#x, want 0", ip6.FlowLabel)
	}

	pcb, err := lookupDarwinTCPPCB64(conn.LocalAddr().(*net.TCPAddr), raddr)
	if err != nil {
		t.Fatalf("lookupDarwinTCPPCB64(ipv6): %v", err)
	}
	if pcb.flowLabel != 0 {
		t.Fatalf("connected TCP PCB FlowLabel = %#x, want 0 with IPV6_AUTOFLOWLABEL=0", pcb.flowLabel)
	}
}
