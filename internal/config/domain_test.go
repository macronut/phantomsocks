package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/macronut/phantomsocks/internal/dns"
)

func TestDeepHostsInheritance(t *testing.T) {
	oldCache, oldProfile := dns.Cache, DefaultProfile
	t.Cleanup(func() { dns.Cache, DefaultProfile = oldCache, oldProfile })
	DefaultProfile = new(Profile)
	dns.Cache = map[string]*dns.Records{
		".example.com":     {CNAME: "broad"},
		".api.example.com": {CNAME: "specific"},
	}
	const host = "a.b.c.api.example.com"
	if dns.LoadParentCache(host) != dns.Cache[".api.example.com"] {
		t.Fatal("wrong cache suffix")
	}
	path := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(path, []byte("192.0.2.1\t"+host+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := LoadHosts(path); err != nil {
		t.Fatal(err)
	}
	if got := dns.Cache[host]; got == nil || got.CNAME != "specific" || got.IPv4Hint == nil {
		t.Fatalf("unexpected inherited records: %+v", got)
	}
}

func TestShortSuffixLookup(t *testing.T) {
	p, ob := new(Profile), new(Outbound)
	p.setDomain(".test", ob)
	for n := 64; n >= 54; n-- {
		key := "." + strings.Repeat("a", n-6) + ".test"
		p.setDomain(key, nil)
		for _, name := range []string{"", "x.test", "x" + key, "x.y.z" + key, strings.Repeat("a.", 40) + "test", "x" + key[1:]} {
			want, off := p.lookupBoundsOnly(name)
			if got, pos := p.GetOutbound(name); got != want || pos != off {
				t.Fatalf("%q: got %p/%d, want %p/%d", name, got, pos, want, off)
			}
		}
	}
}

func TestProfileSuffixLimit(t *testing.T) {
	oldProfile, oldDefault, oldCache := DefaultProfile, DefaultOutbound, dns.Cache
	t.Cleanup(func() { DefaultProfile, DefaultOutbound, dns.Cache = oldProfile, oldDefault, oldCache })
	DefaultProfile, DefaultOutbound, dns.Cache = new(Profile), new(Outbound), make(map[string]*dns.Records)
	allowed := "." + strings.Repeat("a", 58) + ".test"
	long := "." + strings.Repeat("b", 59) + ".test"
	exact := "www" + long
	path := filepath.Join(t.TempDir(), "rules.conf")
	data := "subdomain=0\n" + allowed + "=192.0.2.1\n" + allowed + "[cname]=alias.test\n" + long + "=192.0.2.2\n" + exact + "=192.0.2.3\n" + long + "=[" + exact + "]\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := LoadProfile(path); err != nil {
		t.Fatal(err)
	}
	if len(DefaultProfile.domainMap) != 2 || dns.Cache[long] != nil || dns.Cache[exact] == nil || dns.Cache[allowed] == nil || dns.Cache[allowed].CNAME != "alias.test" {
		t.Fatal("unexpected domain rules or cache entries")
	}
	if _, ok := DefaultProfile.domainMap[exact]; !ok {
		t.Fatal("long exact rule missing")
	}
	if _, off := DefaultProfile.GetOutbound("www" + allowed); off != 3 {
		t.Fatal("64-byte suffix did not match")
	}
}

func TestSuffixLengthBitmap(t *testing.T) {
	p, ob := new(Profile), new(Outbound)
	for _, n := range []int{1, 63, 64} {
		key := "." + strings.Repeat("a", n-1)
		p.setDomain(key, ob)
		host := "x.y" + key
		want, off := p.lookupBoundsOnly(host)
		if got, pos := p.GetOutbound(host); got != want || pos != off {
			t.Fatalf("length %d: got %p/%d, want %p/%d", n, got, pos, want, off)
		}
	}
	for _, key := range []string{strings.Repeat("x", 256), "." + strings.Repeat("x", 64)} {
		p.setDomain(key, ob)
		if _, ok := p.domainMap[key]; ok || p.possibleSuffixLength(len(key)) {
			t.Fatal("oversized rule indexed")
		}
	}
	for _, gap := range []int{2, 62, 66, 126, 129, 190, 193, 254} {
		if p.possibleSuffixLength(gap) {
			t.Errorf("unexpected suffix length %d", gap)
		}
	}
}

func TestDomainLookup(t *testing.T) {
	oldDefault, oldProfile := DefaultOutbound, DefaultProfile
	t.Cleanup(func() {
		DefaultOutbound, DefaultProfile = oldDefault, oldProfile
	})
	p := new(Profile)
	DefaultProfile, DefaultOutbound = p, new(Outbound)
	parent, child, exact := new(Outbound), new(Outbound), new(Outbound)
	p.setDomain("example.com", exact)
	if got, _ := p.GetOutbound("x.example.com"); got != DefaultOutbound {
		t.Fatal("bare rule matched a subdomain")
	}
	p.setDomain(".example.com", parent)
	p.setDomain(".a.example.com", child)
	p.setDomain("x.a.example.com", exact)
	p.setDomain(".blocked.example.com", nil)
	if err := applyProfileAssignment(p, "", "", ".io", "[.example.com]", parent); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host   string
		want   *Outbound
		offset int
	}{
		{strings.Repeat("x.", 100) + "example.com", parent, 199},
		{"x.y.z.a.example.com", child, 5},
		{"x.y.z.blocked.example.com", nil, 5},
		{"x.y.z.unrelated.net", DefaultOutbound, 0},
		{"x.a.example.com", exact, 0},
		{"y.a.example.com", child, 1},
		{"x.b.example.com", parent, 3},
		{"x.blocked.example.com", nil, 1},
		{"example.com", exact, 0},
		{"x.Example.com", DefaultOutbound, 0},
		{"x.io", parent, 1},
		{"a.verylonglabelthatwillbeskipped.example.com", parent, len("a.verylonglabelthatwillbeskipped")},
	} {
		if got, pos := p.GetOutbound(tc.host); got != tc.want || pos != tc.offset {
			t.Errorf("%s: got %p/%d, want %p/%d", tc.host, got, pos, tc.want, tc.offset)
		}
	}
}

func BenchmarkDomain(b *testing.B) {
	for _, size := range []int{100, 100000} {
		for _, mixed := range []bool{false, true} {
			p := &Profile{domainMap: make(map[string]*Outbound, size)}
			ob := new(Outbound)
			for i := range size {
				key := "site" + strconv.Itoa(i) + ".example"
				if mixed && i%2 == 0 {
					key = "." + key
				}
				p.setDomain(key, ob)
			}
			group := strconv.Itoa(size) + "/exactOnly/"
			if mixed {
				group = strconv.Itoa(size) + "/mixed/"
			}
			for label, host := range map[string]string{
				"exact":  "site11.example",
				"parent": "www.site12.example",
				"miss":   "cdn.img.other.net",
			} {
				b.Run(group+label, func(b *testing.B) {
					for b.Loop() {
						p.GetOutbound(host)
					}
				})
			}
		}
	}
}

// lookupBoundsOnly scans label boundaries using only min/max suffix bounds,
// serving as a reference oracle for the bitmap lookup in GetOutbound.
func (p *Profile) lookupBoundsOnly(name string) (*Outbound, int) {
	if cfg, ok := p.domainMap[name]; ok {
		return cfg, 0
	}
	if p.maxSuffixLen == 0 {
		return DefaultOutbound, 0
	}

	offset := max(0, len(name)-p.maxSuffixLen)
	for offset < len(name) {
		off := strings.IndexByte(name[offset:], '.')
		if off == -1 {
			break
		}
		offset += off
		remaining := len(name) - offset
		if remaining < p.minSuffixLen {
			break // All later suffixes are shorter.
		}
		if remaining <= p.maxSuffixLen {
			if cfg, ok := p.domainMap[name[offset:]]; ok {
				return cfg, offset
			}
		}
		offset++
	}

	return DefaultOutbound, 0
}
