//go:build tunnel && (((darwin || freebsd) && rawsocket) || ((darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf))

package tunnel

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestLinkBackendSupportedBSD(t *testing.T) {
	if !linkBackendSupported() {
		t.Fatal("expected linkBackendSupported() == true on BSD/macOS rawsocket build")
	}
}

func makeTestInnerIPv6(src, dst netip.Addr, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 17 // UDP
	pkt[7] = 64
	copy(pkt[8:24], src.AsSlice())
	copy(pkt[24:40], dst.AsSlice())
	copy(pkt[40:], payload)
	return pkt
}

func TestNormalizeRawIPv4HeaderAndDecapsulate(t *testing.T) {
	peer4 := netip.MustParseAddr("198.51.100.1")
	local4 := netip.MustParseAddr("192.0.2.2")
	inner := makeTestInnerIPv6(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), []byte("hello"))

	t.Run("darwin host-order ip_len and DF ip_off", func(t *testing.T) {
		pkt := Encapsulate(nil, inner, peer4, local4, 1)
		// Simulate XNU rip_input: host-order payload length (total - hlen) and host-order ip_off with IP_DF (0x4000).
		binary.NativeEndian.PutUint16(pkt[2:4], uint16(len(inner)))
		binary.NativeEndian.PutUint16(pkt[6:8], 0x4000)

		normalizeRawIPv4Header(pkt, "darwin")
		got := Decapsulate(pkt, peer4, local4)
		if !bytes.Equal(got, inner) {
			t.Fatalf("Decapsulate failed after darwin normalization: got %x, want %x", got, inner)
		}
	})

	t.Run("darwin fragmented packet rejected", func(t *testing.T) {
		pkt := Encapsulate(nil, inner, peer4, local4, 2)
		binary.NativeEndian.PutUint16(pkt[2:4], uint16(len(inner)))
		binary.NativeEndian.PutUint16(pkt[6:8], 0x2000) // MF bit in host byte order

		normalizeRawIPv4Header(pkt, "darwin")
		if got := Decapsulate(pkt, peer4, local4); got != nil {
			t.Fatalf("expected fragmented packet to be rejected, got %d bytes", len(got))
		}
	})

	t.Run("darwin truncated packet not masked", func(t *testing.T) {
		pkt := Encapsulate(nil, inner, peer4, local4, 3)
		binary.NativeEndian.PutUint16(pkt[2:4], uint16(len(inner)))
		binary.NativeEndian.PutUint16(pkt[6:8], 0x4000)
		truncated := pkt[:len(pkt)-4]

		normalizeRawIPv4Header(truncated, "darwin")
		if got := Decapsulate(truncated, peer4, local4); got != nil {
			t.Fatalf("expected truncated packet to be rejected, got %d bytes", len(got))
		}
	})

	t.Run("freebsd network-order packet preserved", func(t *testing.T) {
		pkt := Encapsulate(nil, inner, peer4, local4, 4)
		binary.BigEndian.PutUint16(pkt[6:8], 0x4000)

		normalizeRawIPv4Header(pkt, "freebsd")
		got := Decapsulate(pkt, peer4, local4)
		if !bytes.Equal(got, inner) {
			t.Fatalf("Decapsulate failed on freebsd wire-order packet: got %x, want %x", got, inner)
		}
	})

	t.Run("ios host-order ip_len and DF ip_off", func(t *testing.T) {
		pkt := Encapsulate(nil, inner, peer4, local4, 6)
		binary.NativeEndian.PutUint16(pkt[2:4], uint16(len(inner)))
		binary.NativeEndian.PutUint16(pkt[6:8], 0x4000)

		normalizeRawIPv4Header(pkt, "ios")
		got := Decapsulate(pkt, peer4, local4)
		if !bytes.Equal(got, inner) {
			t.Fatalf("Decapsulate failed after ios normalization: got %x, want %x", got, inner)
		}
	})

	t.Run("illumos network-order packet preserved", func(t *testing.T) {
		pkt := Encapsulate(nil, inner, peer4, local4, 7)
		binary.BigEndian.PutUint16(pkt[6:8], 0x4000)

		normalizeRawIPv4Header(pkt, "illumos")
		got := Decapsulate(pkt, peer4, local4)
		if !bytes.Equal(got, inner) {
			t.Fatalf("Decapsulate failed on illumos wire-order packet: got %x, want %x", got, inner)
		}
	})

	t.Run("dragonfly legacy host-order auto-detected", func(t *testing.T) {
		pkt := Encapsulate(nil, inner, peer4, local4, 5)
		binary.NativeEndian.PutUint16(pkt[2:4], uint16(len(inner)))
		binary.NativeEndian.PutUint16(pkt[6:8], 0x4000)

		normalizeRawIPv4Header(pkt, "dragonfly")
		got := Decapsulate(pkt, peer4, local4)
		if !bytes.Equal(got, inner) {
			t.Fatalf("Decapsulate failed after dragonfly normalization: got %x, want %x", got, inner)
		}
	})
}
