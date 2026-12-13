package netutil

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestRandomDomain(t *testing.T) {
	for n, options := range tldsByLength {
		if len(options) == 0 {
			continue
		}
		for _, label := range []string{"A", "ab", "test", strings.Repeat("x", 63)} {
			orig := label + ".b." + strings.Repeat("x", n)
			for range 100 {
				buf := []byte(orig)
				if !randomDomain(buf) || strings.EqualFold(string(buf), orig) {
					t.Fatalf("failed to replace %q", orig)
				}
				parts := strings.Split(string(buf), ".")
				if len(parts) != 3 || len(parts[0]) != len(label) || len(parts[1]) != 1 || !slices.Contains(options, parts[2]) {
					t.Fatalf("invalid structure or TLD: %q", buf)
				}
				for _, s := range parts[:2] {
					if strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") || (len(s) >= 4 && s[2:4] == "--") || strings.Trim(s, DomainBytes) != "" {
						t.Fatalf("invalid label %q", s)
					}
				}
			}
		}
	}
}

func TestRandomLongTLD(t *testing.T) {
	for n := 4; n <= 63; n++ {
		buf := []byte("a." + strings.Repeat("9", n))
		if !randomDomain(buf) || buf[1] != '.' || len(bytes.Trim(buf[2:], "abcdefghijklmnopqrstuvwxyz")) != 0 {
			t.Fatalf("invalid %d-byte TLD: %q", n, buf)
		}
	}
	if randomDomain([]byte("a." + strings.Repeat("x", 64))) {
		t.Fatal("accepted oversized TLD")
	}
}

func TestRandomDomainInvalid(t *testing.T) {
	for _, host := range []string{"localhost", ".com", "a..com", "x.", "x.a", strings.Repeat("a", 64) + ".org", strings.Repeat("abc.", 63) + "com"} {
		if randomDomain([]byte(host)) {
			t.Fatalf("accepted %q", host)
		}
	}
}

func TestFakePayloadHostPort(t *testing.T) {
	const host = "www.example.com:443"
	const prefix = "Host: "
	original := prefix + host + "\r\n"
	buf := []byte(original)
	fake, _ := FakePayload(buf, len(prefix), len(host), false)
	if string(buf) != original || !bytes.HasPrefix(fake, []byte(prefix)) || !bytes.HasSuffix(fake, []byte(":443\r\n")) || len(fake) != len(buf) {
		t.Fatalf("unexpected rewrite: %q", fake)
	}
}
