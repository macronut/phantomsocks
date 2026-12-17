//go:build freebsd && rawsocket && !bpf

package packet

import (
	"testing"
	"unsafe"
)

func TestFreeBSDTCPInfoLayout(t *testing.T) {
	if got := unsafe.Sizeof(freebsdTCPInfo{}); got != 236 {
		t.Fatalf("sizeof(freebsdTCPInfo) = %d, want 236", got)
	}
	if got := unsafe.Offsetof(freebsdTCPInfo{}.Options); got != 5 {
		t.Fatalf("offsetof(freebsdTCPInfo.Options) = %d, want 5", got)
	}
	if got := unsafe.Offsetof(freebsdTCPInfo{}.Rto); got != 8 {
		t.Fatalf("offsetof(freebsdTCPInfo.Rto) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(freebsdTCPInfo{}.RcvSpace); got != 96 {
		t.Fatalf("offsetof(freebsdTCPInfo.RcvSpace) = %d, want 96", got)
	}
	if got := unsafe.Offsetof(freebsdTCPInfo{}.SndNxt); got != 108 {
		t.Fatalf("offsetof(freebsdTCPInfo.SndNxt) = %d, want 108", got)
	}
	if got := unsafe.Offsetof(freebsdTCPInfo{}.RcvNxt); got != 112 {
		t.Fatalf("offsetof(freebsdTCPInfo.RcvNxt) = %d, want 112", got)
	}
}
