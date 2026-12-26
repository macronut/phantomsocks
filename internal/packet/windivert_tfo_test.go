//go:build windows && windivert

package packet

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestWinDivertTFOCookieCacheTTL(t *testing.T) {
	const dst = "198.51.100.99"
	deleteWinDivertTFOCookie(dst)
	defer deleteWinDivertTFOCookie(dst)

	if _, ok := loadWinDivertTFOCookie(dst); ok {
		t.Fatal("expected empty cookie cache initially")
	}

	want := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	storeWinDivertTFOCookie(dst, want)
	got, ok := loadWinDivertTFOCookie(dst)
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("loadWinDivertTFOCookie = (%x, %v), want (%x, true)", got, ok, want)
	}

	// Expired entries must be evicted on load.
	tfoCookiesMu.Lock()
	tfoCookies[dst] = winDivertTFOCookie{
		cookie:  want,
		expires: time.Now().Add(-time.Second),
	}
	tfoCookiesMu.Unlock()
	if _, ok := loadWinDivertTFOCookie(dst); ok {
		t.Fatal("expected expired cookie to be evicted")
	}
}

func TestWinDivertRandFlow(t *testing.T) {
	dst := netip.MustParseAddr("2001:db8::99")
	key := handshakeKey{remoteIP: dst, remotePort: 443, localPort: 54321}
	entry := &winDivertFlowEntry{tracker: &RandFlowTracker{}}
	entry.tracker.Add(1000, 100)
	registerWinDivertRandFlow(key, entry)
	defer unregisterWinDivertRandFlow(key, entry)

	makePkt := func(seq uint32, flags byte, payloadLen int) []byte {
		pkt := make([]byte, 40+20+payloadLen)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(20+payloadLen))
		pkt[6] = 6
		pkt[7] = 64
		d16 := dst.As16()
		copy(pkt[24:40], d16[:])
		binary.BigEndian.PutUint16(pkt[40:42], 54321)
		binary.BigEndian.PutUint16(pkt[42:44], 443)
		binary.BigEndian.PutUint32(pkt[44:48], seq)
		pkt[52] = 5 << 4
		pkt[53] = flags
		return pkt
	}

	inRange := makePkt(1020, 0x18, 10)
	maybeRandomizeWinDivertFlowLabel(inRange)
	if fl := binary.BigEndian.Uint32(inRange[0:4]) & 0x000fffff; fl == 0 {
		t.Fatal("expected in-range payload packet to receive non-zero FlowLabel")
	}

	outRange := makePkt(1200, 0x18, 10)
	maybeRandomizeWinDivertFlowLabel(outRange)
	if fl := binary.BigEndian.Uint32(outRange[0:4]) & 0x000fffff; fl != 0 {
		t.Fatalf("expected out-of-range packet FlowLabel 0, got %#x", fl)
	}

	synPkt := makePkt(1020, 0x02, 10)
	maybeRandomizeWinDivertFlowLabel(synPkt)
	if fl := binary.BigEndian.Uint32(synPkt[0:4]) & 0x000fffff; fl != 0 {
		t.Fatalf("expected SYN packet FlowLabel 0, got %#x", fl)
	}
}
