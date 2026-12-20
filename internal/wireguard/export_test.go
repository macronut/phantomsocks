//go:build wireguard

package wireguard

import (
	"crypto/ecdh"
	"crypto/rand"
	"strconv"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/device"
)

func NewTestKey(t testing.TB) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Keep raw UAPI state (including private keys) inside this test helper.
func deviceStat(t testing.TB, d *device.Device, key string) int {
	t.Helper()
	s, err := d.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(s, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatalf("missing %s", key)
	return 0
}
func (s *Server) Stat(t testing.TB, key string) int {
	t.Helper()
	return deviceStat(t, s.dev, key)
}
