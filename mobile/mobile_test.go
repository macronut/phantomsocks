package mobile

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/proxy/tunproxy"
)

type fakeTUN struct {
	closed bool
}

func (f *fakeTUN) Close() error {
	f.closed = true
	return nil
}

type captureLogHandler struct {
	mu   sync.Mutex
	logs []string
}

func (c *captureLogHandler) WriteLog(level, message string) {
	c.mu.Lock()
	c.logs = append(c.logs, level+":"+message)
	c.mu.Unlock()
}

func TestMobileLifecycleAndHotReload(t *testing.T) {
	origStart := startTUNFromFD
	t.Cleanup(func() {
		startTUNFromFD = origStart
		_ = Stop()
		SetLogHandler(nil)
		dns.VirtualAddrPrefix = dns.DefaultVirtualAddrPrefix
	})

	var (
		gotFD      int
		gotMTU     int
		gotDNSAddr netip.Addr
		lastTUN    *fakeTUN
	)
	startTUNFromFD = func(fd, mtu int, cfg tunproxy.StackConfig) (tunCloser, error) {
		gotFD = fd
		gotMTU = mtu
		gotDNSAddr = cfg.DNSAddr
		lastTUN = &fakeTUN{}
		return lastTUN, nil
	}

	logger := &captureLogHandler{}
	SetLogLevel("info")
	SetLogHandler(logger)

	workDir := t.TempDir()
	profilePath := filepath.Join(workDir, "user.conf")
	if err := os.WriteFile(profilePath, []byte("[https]\nexample.com=93.184.216.34\n"), 0600); err != nil {
		t.Fatalf("write profile: %v", err)
	}

	cfgJSON := `{
		"profiles": ["user.conf"],
		"dns": [{"name": "default", "address": "udp://8.8.8.8:53"}],
		"outbounds": [
			{"name": "default", "dns": "default"},
			{"name": "https", "dns": "default", "hint": "fakeip,tls-frag"}
		]
	}`

	if err := Start(cfgJSON, workDir, 42, 1500, "198.19.0.2"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !IsRunning() {
		t.Fatal("expected IsRunning() == true")
	}
	if gotFD != 42 || gotMTU != 1500 || gotDNSAddr != netip.MustParseAddr("198.19.0.2") {
		t.Fatalf("unexpected TUN args: fd=%d mtu=%d dns=%v", gotFD, gotMTU, gotDNSAddr)
	}

	// Default Android FakeIP range should be 198.18.0.0/16 when vaddrprefix is omitted.
	if dns.VirtualAddrPrefix != netip.MustParsePrefix("198.18.0.0/16") {
		t.Fatalf("unexpected FakeIP prefix: %v", dns.VirtualAddrPrefix)
	}
	if idx, ok := dns.ParseFakeIPIndex(net.IPv4(198, 18, 0, 1).To4()); !ok || idx != 1 {
		t.Fatalf("ParseFakeIPIndex(198.18.0.1) = (%d, %v), want (1, true)", idx, ok)
	}
	if _, ok := dns.ParseFakeIPIndex(net.IPv4(198, 19, 0, 2).To4()); ok {
		t.Fatal("198.19.0.2 (virtual DNS) must not match 198.18.0.0/16 FakeIP range")
	}

	// Starting twice must fail.
	if err := Start(cfgJSON, workDir, 43, 1500, "198.19.0.2"); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("expected ErrAlreadyRunning, got %v", err)
	}

	// Verify initial rule lookup.
	if ob, _ := config.DefaultProfile.GetOutbound("example.com"); ob == nil || ob.Hints.IP&config.IPHintFakeIP == 0 {
		t.Fatalf("expected example.com to match fakeip outbound, got %+v", ob)
	}

	// Update user.conf and hot-reload rules without stopping TUN.
	if err := os.WriteFile(profilePath, []byte("[https]\nnew.example.org=198.51.100.7\n"), 0600); err != nil {
		t.Fatalf("update profile: %v", err)
	}
	if err := ReloadRules(); err != nil {
		t.Fatalf("ReloadRules: %v", err)
	}
	if lastTUN.closed {
		t.Fatal("ReloadRules must not close active TUN")
	}
	if ob, _ := config.DefaultProfile.GetOutbound("new.example.org"); ob == nil || ob.Hints.IP&config.IPHintFakeIP == 0 {
		t.Fatalf("expected new.example.org after ReloadRules, got %+v", ob)
	}

	// Soft-reload config JSON.
	if err := ReloadConfig(cfgJSON, workDir); err != nil {
		t.Fatalf("ReloadConfig: %v", err)
	}
	if lastTUN.closed {
		t.Fatal("ReloadConfig must not close active TUN")
	}

	// Stop cleans up TUN and global state.
	if err := Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if IsRunning() {
		t.Fatal("expected IsRunning() == false after Stop")
	}
	if !lastTUN.closed {
		t.Fatal("expected TUN Close() to be called on Stop")
	}
	if err := ReloadRules(); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("expected ErrNotRunning after Stop, got %v", err)
	}
}

func TestValidateProfileWithConfig(t *testing.T) {
	cfgJSON := `{"outbounds":[{"name":"default"},{"name":"https"}]}`

	valid := strings.Join([]string{
		"# comment",
		"dns-min-ttl=60",
		"[https]",
		"example.com",
		".example.com",
		"example.net=93.184.216.34",
		"example.com[cname]=cdn.example.com",
		"example.com[ech]=AQID",
	}, "\n")
	if err := ValidateProfileWithConfig(valid, cfgJSON); err != nil {
		t.Fatalf("expected valid profile, got error: %v", err)
	}

	invalidCases := []struct {
		name    string
		content string
		wantSub string
	}{
		{"unknown outbound", "[missing]\nexample.com\n", `unknown outbound "missing"`},
		{"unclosed section", "[https\nexample.com\n", "unclosed section"},
		{"bad ttl", "dns-min-ttl=abc\n", "invalid dns-min-ttl"},
		{"bad ech", "[https]\nexample.com[ech]=!!!not-base64!!!\n", "invalid base64 ech"},
		{"oversized suffix", "[https]\n." + strings.Repeat("a", 64) + "\n", "exceeds 64 bytes"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateProfileWithConfig(tc.content, cfgJSON)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("ValidateProfileWithConfig(%s) = %v, want substring %q", tc.name, err, tc.wantSub)
			}
		})
	}
}

func TestAvailableHints(t *testing.T) {
	hints := AvailableHints()
	if !strings.Contains(hints, "fakeip") || !strings.Contains(hints, "tls-frag") {
		t.Fatalf("AvailableHints() missing expected user hints: %q", hints)
	}
}

type capturePacketWriter struct {
	mu      sync.Mutex
	packets [][]byte
	ch      chan []byte
}

func (w *capturePacketWriter) WritePacket(pkt []byte, family int) {
	if family != 4 && family != 6 {
		return
	}
	cp := append([]byte(nil), pkt...)
	w.mu.Lock()
	w.packets = append(w.packets, cp)
	w.mu.Unlock()
	select {
	case w.ch <- cp:
	default:
	}
}

func TestStartPacketTunnelLifecycle(t *testing.T) {
	t.Cleanup(func() {
		_ = Stop()
		dns.VirtualAddrPrefix = dns.DefaultVirtualAddrPrefix
	})

	cfgJSON := `{
		"dns": [{"name": "default", "address": "udp://8.8.8.8:53"}],
		"outbounds": [{"name": "default", "dns": "default"}]
	}`

	if err := StartPacketTunnel(cfgJSON, "", 1500, "198.19.0.2", nil); err == nil {
		t.Fatal("expected error when writer is nil")
	}

	writer := &capturePacketWriter{ch: make(chan []byte, 8)}
	if err := StartPacketTunnel(cfgJSON, "", 1500, "198.19.0.2", writer); err != nil {
		if strings.Contains(err.Error(), "requires building with -tags tunnel") {
			t.Skip(err)
		}
		t.Fatalf("StartPacketTunnel: %v", err)
	}
	if !IsRunning() {
		t.Fatal("expected IsRunning() == true")
	}

	// Empty packet is a no-op; invalid IP version returns an error.
	if err := WritePacket(nil); err != nil {
		t.Fatalf("WritePacket(nil): %v", err)
	}
	if err := WritePacket([]byte{0x00}); err == nil {
		t.Fatal("expected error for invalid IP version")
	}

	if err := Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := WritePacket([]byte{0x45}); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("expected ErrNotRunning after Stop, got %v", err)
	}
}
