// Package mobile exposes a gomobile- and JNI-friendly lifecycle API for running
// phantomsocks inside an Android VpnService (FakeIP-only TUN + virtual DNS).
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/control"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/proxy/tunproxy"
)

const (
	defaultMemoryLimitBytes    int64 = 64 << 20 // 64 MiB (Android VpnService)
	defaultIOSMemoryLimitBytes int64 = 30 << 20 // 30 MiB (iOS NEPacketTunnelProvider 50 MiB cap)
)

var (
	// ErrAlreadyRunning is returned when Start is called while a session is active.
	ErrAlreadyRunning = errors.New("phantomsocks mobile service is already running")
	// ErrNotRunning is returned when an operation requires an active session.
	ErrNotRunning = errors.New("phantomsocks mobile service is not running")
)

// LogHandler receives structured log lines from the Go core (for Logcat / UI log view).
type LogHandler interface {
	WriteLog(level, message string)
}

// PacketWriter receives outbound L3 IP packets produced by the gVisor netstack
// when running in packet-flow mode (such as Apple's NEPacketTunnelFlow on iOS/macOS).
// family is 4 for IPv4 or 6 for IPv6.
type PacketWriter interface {
	WritePacket(packet []byte, family int)
}

type tunCloser interface {
	Close() error
}

type packetBridge interface {
	InjectInbound(packet []byte) error
	Close() error
}

var (
	mu           sync.Mutex
	running      bool
	activeConfig config.ServiceConfig
	activeTUN    tunCloser
	activeBridge atomic.Pointer[packetBridge]

	logMu      sync.RWMutex
	logHandler LogHandler
	logLevel   = slog.LevelInfo

	// Overridable in tests on non-Linux hosts.
	startTUNFromFD = func(fd, mtu int, cfg tunproxy.StackConfig) (tunCloser, error) {
		return tunproxy.StartFromFD(fd, mtu, cfg)
	}
	startPacketBridge = func(mtu int, cfg tunproxy.StackConfig, onOutbound func([]byte, int)) (packetBridge, error) {
		return tunproxy.NewPacketBridge(mtu, cfg, onOutbound)
	}
)

// SetMemoryLimitMB sets the Go runtime soft memory limit (in MiB) to help keep
// the Android VpnService process below LMK thresholds. Non-positive values are ignored.
func SetMemoryLimitMB(mb int) {
	if mb > 0 {
		debug.SetMemoryLimit(int64(mb) << 20)
	}
}

// SetLogHandler installs a callback for core logs and configures slog to forward to it.
func SetLogHandler(handler LogHandler) {
	logMu.Lock()
	logHandler = handler
	level := logLevel
	logMu.Unlock()

	if handler == nil {
		slog.SetDefault(slog.New(slog.DiscardHandler))
		return
	}
	slog.SetDefault(slog.New(&callbackSlogHandler{level: level}))
}

// SetLogLevel updates the minimum log level ("debug", "info", "warn", "error", "off").
func SetLogLevel(levelStr string) {
	var (
		lvl     slog.Level
		discard bool
	)
	switch strings.ToLower(strings.TrimSpace(levelStr)) {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "", "error":
		lvl = slog.LevelError
	case "off":
		discard = true
	default:
		lvl = slog.LevelError
	}

	logMu.Lock()
	logLevel = lvl
	handler := logHandler
	logMu.Unlock()

	if discard || handler == nil {
		slog.SetDefault(slog.New(slog.DiscardHandler))
		return
	}
	slog.SetDefault(slog.New(&callbackSlogHandler{level: lvl}))
}

type callbackSlogHandler struct {
	level slog.Level
	attrs []slog.Attr
	group string
}

func (h *callbackSlogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level
}

func (h *callbackSlogHandler) Handle(_ context.Context, r slog.Record) error {
	logMu.RLock()
	cb := logHandler
	logMu.RUnlock()
	if cb == nil {
		return nil
	}

	var b strings.Builder
	b.WriteString(r.Message)
	writeAttr := func(a slog.Attr) {
		if a.Equal(slog.Attr{}) {
			return
		}
		b.WriteByte(' ')
		if h.group != "" {
			b.WriteString(h.group)
			b.WriteByte('.')
		}
		b.WriteString(a.Key)
		b.WriteByte('=')
		b.WriteString(a.Value.String())
	}
	for _, a := range h.attrs {
		writeAttr(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(a)
		return true
	})

	cb.WriteLog(strings.ToLower(r.Level.String()), b.String())
	return nil
}

func (h *callbackSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := make([]slog.Attr, len(h.attrs), len(h.attrs)+len(attrs))
	copy(next, h.attrs)
	next = append(next, attrs...)
	return &callbackSlogHandler{level: h.level, attrs: next, group: h.group}
}

func (h *callbackSlogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	group := name
	if h.group != "" {
		group = h.group + "." + name
	}
	return &callbackSlogHandler{level: h.level, attrs: h.attrs, group: group}
}

func mobileStackConfig(parsedDNS netip.Addr) tunproxy.StackConfig {
	cfg := tunproxy.StackConfig{DNSAddr: parsedDNS}
	if runtime.GOOS == "ios" {
		cfg.TCPBufMax = 128 << 10
		cfg.UDPMaxSessions = 256
		cfg.BridgeQueueSize = 256
	}
	return cfg
}

func prepareServiceLocked(configJSON, workDir, dnsAddr string) (config.ServiceConfig, netip.Addr, error) {
	if running {
		return config.ServiceConfig{}, netip.Addr{}, ErrAlreadyRunning
	}

	applyDefaultMemoryLimit()

	cfg, err := parseServiceConfig(configJSON, workDir)
	if err != nil {
		return config.ServiceConfig{}, netip.Addr{}, err
	}

	var parsedDNS netip.Addr
	if dnsAddr = strings.TrimSpace(dnsAddr); dnsAddr != "" {
		parsedDNS, err = netip.ParseAddr(dnsAddr)
		if err != nil {
			return config.ServiceConfig{}, netip.Addr{}, fmt.Errorf("invalid virtual DNS address %q: %w", dnsAddr, err)
		}
		parsedDNS = parsedDNS.Unmap()
	}

	if err := applyConfigLocked(cfg); err != nil {
		config.Reset()
		return config.ServiceConfig{}, netip.Addr{}, err
	}
	if err := cfg.LoadRules(); err != nil {
		config.Reset()
		return config.ServiceConfig{}, netip.Addr{}, fmt.Errorf("load rules: %w", err)
	}
	return cfg, parsedDNS, nil
}

// Start parses configJSON, initializes DNS/outbounds/rules, and attaches the
// userspace gVisor TUN stack to tunFD (with optional virtual DNS interception at
// dnsAddr:53). Ownership of tunFD transfers to the service on success.
func Start(configJSON, workDir string, tunFD, mtu int, dnsAddr string) error {
	mu.Lock()
	defer mu.Unlock()

	cfg, parsedDNS, err := prepareServiceLocked(configJSON, workDir, dnsAddr)
	if err != nil {
		return err
	}

	srv, err := startTUNFromFD(tunFD, mtu, mobileStackConfig(parsedDNS))
	if err != nil {
		config.Reset()
		return err
	}

	activeConfig = cfg
	activeTUN = srv
	activeBridge.Store(nil)
	running = true
	slog.Info("mobile service started", "mode", "fd", "mtu", mtu, "dns", dnsAddr)
	return nil
}

// StartPacketTunnel parses configJSON, initializes DNS/outbounds/rules, and
// starts the userspace gVisor stack in packet-flow mode for Apple
// NEPacketTunnelProvider (iOS and macOS). Inbound packets from
// NEPacketTunnelFlow.readPackets should be passed to WritePacket, and outbound
// packets are delivered to writer.WritePacket.
func StartPacketTunnel(configJSON, workDir string, mtu int, dnsAddr string, writer PacketWriter) error {
	if writer == nil {
		return errors.New("packet writer is required")
	}

	mu.Lock()
	defer mu.Unlock()

	cfg, parsedDNS, err := prepareServiceLocked(configJSON, workDir, dnsAddr)
	if err != nil {
		return err
	}

	bridge, err := startPacketBridge(mtu, mobileStackConfig(parsedDNS), writer.WritePacket)
	if err != nil {
		config.Reset()
		return err
	}

	activeConfig = cfg
	activeTUN = bridge
	activeBridge.Store(&bridge)
	running = true
	slog.Info("mobile service started", "mode", "packet-flow", "mtu", mtu, "dns", dnsAddr)
	return nil
}

// WritePacket injects a single raw L3 IPv4/IPv6 packet (for example from
// Apple's NEPacketTunnelFlow.readPackets) into the running packet-flow stack.
func WritePacket(packet []byte) error {
	bp := activeBridge.Load()
	if bp == nil || *bp == nil {
		return ErrNotRunning
	}
	return (*bp).InjectInbound(packet)
}

func applyDefaultMemoryLimit() {
	if runtime.GOOS == "ios" {
		debug.SetGCPercent(50)
		debug.SetMemoryLimit(defaultIOSMemoryLimitBytes)
		return
	}
	debug.SetMemoryLimit(defaultMemoryLimitBytes)
}

// Stop shuts down the TUN stack, closes tunFD, and resets in-memory core state.
func Stop() error {
	mu.Lock()
	defer mu.Unlock()

	if !running {
		return nil
	}

	activeBridge.Store(nil)
	var closeErr error
	if activeTUN != nil {
		closeErr = activeTUN.Close()
		activeTUN = nil
	}
	config.Reset()
	activeConfig = config.ServiceConfig{}
	running = false
	slog.Info("mobile service stopped")
	return closeErr
}

// IsRunning reports whether the mobile VPN core is currently active.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return running
}

// ReloadRules hot-reloads profile and hosts files from disk without restarting
// the active TUN interface.
func ReloadRules() error {
	mu.Lock()
	defer mu.Unlock()

	if !running {
		return ErrNotRunning
	}

	config.ResetProfile()
	if err := activeConfig.LoadRules(); err != nil {
		return fmt.Errorf("reload rules: %w", err)
	}
	slog.Info("mobile rules reloaded", "profiles", len(activeConfig.Profiles))
	return nil
}

// ReloadConfig soft-reloads DNS upstreams, outbounds, and rules from configJSON
// without tearing down the active TUN interface (FakeIP prefix / MTU changes
// still require a full Stop + Start).
func ReloadConfig(configJSON, workDir string) error {
	mu.Lock()
	defer mu.Unlock()

	if !running {
		return ErrNotRunning
	}

	cfg, err := parseServiceConfig(configJSON, workDir)
	if err != nil {
		return err
	}

	if err := applyConfigLocked(cfg); err != nil {
		return err
	}
	if err := cfg.LoadRules(); err != nil {
		return fmt.Errorf("reload config rules: %w", err)
	}
	activeConfig = cfg
	slog.Info("mobile config reloaded")
	return nil
}

// FlushDNS clears dynamic DNS cache entries. Pass "" or "all" to flush all entries.
func FlushDNS(target string) int {
	return control.FlushDNS(target)
}

// LookupHost resolves domain using the active profile and returns comma-separated IPs.
func LookupHost(domain string) (string, error) {
	ips, err := control.LookupHost(domain)
	if err != nil {
		return "", err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return strings.Join(out, ","), nil
}

// ValidateProfile checks .conf profile syntax against currently configured outbounds.
func ValidateProfile(content string) error {
	return config.ValidateProfile(content)
}

// ValidateProfileWithConfig checks .conf profile syntax against the outbounds
// declared in configJSON (works even when the VPN service is stopped).
func ValidateProfileWithConfig(content, configJSON string) error {
	var cfg config.ServiceConfig
	if strings.TrimSpace(configJSON) != "" {
		if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
			return fmt.Errorf("parse config JSON: %w", err)
		}
	}
	names := make([]string, 0, len(cfg.Outbounds))
	for _, outbound := range cfg.Outbounds {
		if outbound.Name != "" {
			names = append(names, outbound.Name)
		}
	}
	return config.ValidateProfileWithOutbounds(content, names)
}

// AvailableHints returns a sorted, comma-separated list of hint names supported
// by the active packet backend (e.g. userBackend on non-Root Android).
func AvailableHints() string {
	hints := packet.Current().Hints()
	names := make([]string, 0, len(hints))
	for name := range hints {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func parseServiceConfig(configJSON, workDir string) (config.ServiceConfig, error) {
	var cfg config.ServiceConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return config.ServiceConfig{}, fmt.Errorf("parse config JSON: %w", err)
	}
	if workDir != "" {
		for i, p := range cfg.Profiles {
			if p != "" && !filepath.IsAbs(p) {
				cfg.Profiles[i] = filepath.Join(workDir, p)
			}
		}
		if cfg.HostsFile != "" && !filepath.IsAbs(cfg.HostsFile) {
			cfg.HostsFile = filepath.Join(workDir, cfg.HostsFile)
		}
	}
	return cfg, nil
}

func applyConfigLocked(cfg config.ServiceConfig) error {
	if cfg.VirtualAddrPrefix != "" {
		if err := dns.SetVirtualAddrPrefix(cfg.VirtualAddrPrefix); err != nil {
			return fmt.Errorf("invalid vaddrprefix %q: %w", cfg.VirtualAddrPrefix, err)
		}
	} else {
		_ = dns.SetVirtualAddrPrefix(dns.DefaultVirtualAddrPrefix.String())
	}
	config.Apply(cfg.DNS, cfg.Outbounds)
	return nil
}
