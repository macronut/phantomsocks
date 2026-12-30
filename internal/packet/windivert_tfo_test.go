//go:build windows && windivert

package packet

import (
	"bytes"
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
