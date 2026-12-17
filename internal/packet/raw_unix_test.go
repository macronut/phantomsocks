//go:build (linux && rawsocket) || ((darwin || freebsd) && rawsocket && !bpf)

package packet

import "testing"

func TestScaledTCPWindow(t *testing.T) {
	if got := scaledTCPWindow(0, 6); got != defaultTCPWindow {
		t.Fatalf("zero rcvWnd = %d, want %d", got, defaultTCPWindow)
	}
	if got := scaledTCPWindow(65536, 6); got != 1024 {
		t.Fatalf("scaled window = %d, want 1024", got)
	}
	if got := scaledTCPWindow(100000, 0); got != 65535 {
		t.Fatalf("clamped window = %d, want 65535", got)
	}
}
