//go:build windows && windivert

package packet

import (
	"bytes"
	"net"
	"testing"
)

func TestWinDivertPendingTFOMatching(t *testing.T) {
	dst4 := net.IPv4(1, 1, 1, 1)
	entry4 := &winDivertPendingTFO{
		dstIP:   dst4,
		dstPort: 443,
		hint:    TCPHintTFO,
		payload: []byte("hello-v4"),
	}
	registerPendingTFO(false, 51234, entry4)
	defer clearPendingTFO(false, 51234, entry4)

	// Mismatched destination IP or port must not consume the entry.
	if got := takePendingTFO(false, 51234, net.IPv4(8, 8, 8, 8), 443); got != nil {
		t.Fatalf("matched wrong dst IP: %+v", got)
	}
	if got := takePendingTFO(false, 51234, dst4, 80); got != nil {
		t.Fatalf("matched wrong dst port: %+v", got)
	}

	// Exact match consumes once.
	got := takePendingTFO(false, 51234, dst4, 443)
	if got == nil || !bytes.Equal(got.payload, []byte("hello-v4")) {
		t.Fatalf("takePendingTFO IPv4 = %+v, want hello-v4", got)
	}
	if again := takePendingTFO(false, 51234, dst4, 443); again != nil {
		t.Fatalf("expected one-shot consumption, got %+v", again)
	}

	// IPv6 entry is tracked independently on the same port.
	dst6 := net.ParseIP("2606:4700:4700::1111")
	entry6 := &winDivertPendingTFO{
		dstIP:   dst6,
		dstPort: 443,
		hint:    TCPHintTFO | TCPHintSYNX2,
		payload: []byte("hello-v6"),
	}
	registerPendingTFO(true, 51234, entry6)
	defer clearPendingTFO(true, 51234, entry6)

	got6 := takePendingTFO(true, 51234, dst6, 443)
	if got6 == nil || !bytes.Equal(got6.payload, []byte("hello-v6")) {
		t.Fatalf("takePendingTFO IPv6 = %+v, want hello-v6", got6)
	}
}
