//go:build darwin

package packet

import (
	"encoding/binary"
	"net"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestDarwinABIStructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(darwinTCPConnectionInfo{}); got != unix.SizeofTCPConnectionInfo {
		t.Fatalf("sizeof(darwinTCPConnectionInfo) = %d, want %d", got, unix.SizeofTCPConnectionInfo)
	}
	if got := unsafe.Offsetof(darwinTCPConnectionInfo{}.TFOFlags); got != 52 {
		t.Fatalf("offsetof(darwinTCPConnectionInfo.TFOFlags) = %d, want 52", got)
	}
	if got := unsafe.Offsetof(darwinTCPConnectionInfo{}.Txpackets); got != 56 {
		t.Fatalf("offsetof(darwinTCPConnectionInfo.Txpackets) = %d, want 56", got)
	}
	if got := unsafe.Sizeof(saEndpoints{}); got != 40 {
		t.Fatalf("sizeof(saEndpoints) = %d, want 40", got)
	}
	if got := unsafe.Offsetof(saEndpoints{}.SrcAddr); got != 8 {
		t.Fatalf("offsetof(saEndpoints.SrcAddr) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(saEndpoints{}.SrcAddrLen); got != 16 {
		t.Fatalf("offsetof(saEndpoints.SrcAddrLen) = %d, want 16", got)
	}
	if got := unsafe.Offsetof(saEndpoints{}.DstAddr); got != 24 {
		t.Fatalf("offsetof(saEndpoints.DstAddr) = %d, want 24", got)
	}
	if got := unsafe.Offsetof(saEndpoints{}.DstAddrLen); got != 32 {
		t.Fatalf("offsetof(saEndpoints.DstAddrLen) = %d, want 32", got)
	}
}

func TestDarwinSockaddrEncoding(t *testing.T) {
	var pinner runtime.Pinner
	defer pinner.Unpin()

	fam4, ep4, err := buildDarwinEndpoints(
		&pinner,
		&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0},
		&net.TCPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443},
	)
	if err != nil {
		t.Fatalf("IPv4 buildDarwinEndpoints failed: %v", err)
	}
	if fam4 != unix.AF_INET || ep4.SrcAddrLen != unix.SizeofSockaddrInet4 || ep4.DstAddrLen != unix.SizeofSockaddrInet4 {
		t.Fatalf("unexpected IPv4 endpoints: family=%d ep=%+v", fam4, ep4)
	}
	dst4 := (*unix.RawSockaddrInet4)(ep4.DstAddr)
	if dst4.Len != unix.SizeofSockaddrInet4 || dst4.Family != unix.AF_INET || dst4.Addr != [4]byte{1, 1, 1, 1} {
		t.Fatalf("unexpected dst4: %+v", dst4)
	}
	var portBytes [2]byte
	*(*uint16)(unsafe.Pointer(&portBytes[0])) = dst4.Port
	if port := binary.BigEndian.Uint16(portBytes[:]); port != 443 {
		t.Fatalf("dst4 port = %d, want 443", port)
	}

	fam6, ep6, err := buildDarwinEndpoints(
		&pinner,
		nil,
		&net.TCPAddr{IP: net.ParseIP("2606:4700:4700::1111"), Port: 853},
	)
	if err != nil {
		t.Fatalf("IPv6 buildDarwinEndpoints failed: %v", err)
	}
	if fam6 != unix.AF_INET6 || ep6.SrcAddr != nil || ep6.SrcAddrLen != 0 || ep6.DstAddrLen != unix.SizeofSockaddrInet6 {
		t.Fatalf("unexpected IPv6 endpoints: family=%d ep=%+v", fam6, ep6)
	}
}

func TestDarwinTCPConnectionInfoAndCookieCache(t *testing.T) {
	fd, err := openDarwinTCPSocket(unix.AF_INET, 64, 1400, true)
	if err != nil {
		t.Fatalf("openDarwinTCPSocket failed: %v", err)
	}
	defer unix.Close(fd)

	info, err := getsockoptDarwinTCPConnectionInfo(fd)
	if err != nil {
		t.Fatalf("getsockoptDarwinTCPConnectionInfo failed: %v", err)
	}
	if info.State != 0 {
		t.Fatalf("unbound socket TCP_CONNECTION_INFO state = %d, want 0 (TCPS_CLOSED)", info.State)
	}

	const key = "198.51.100.42"
	darwinTFOCacheMu.Lock()
	delete(darwinTFOCache, key)
	darwinTFOCacheMu.Unlock()
	if hasPrimedDarwinTFO(key) {
		t.Fatal("expected unprimed IP to return false")
	}
	markPrimedDarwinTFO(key)
	if !hasPrimedDarwinTFO(key) {
		t.Fatal("expected primed IP to return true")
	}
	darwinTFOCacheMu.Lock()
	darwinTFOCache[key] = time.Now().Add(-time.Second)
	darwinTFOCacheMu.Unlock()
	if hasPrimedDarwinTFO(key) {
		t.Fatal("expected expired cache entry to return false")
	}
	darwinTFOCacheMu.Lock()
	delete(darwinTFOCache, key)
	darwinTFOCacheMu.Unlock()
}
