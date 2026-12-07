//go:build tunnel

package tunnel

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/packet"
)

const interfacePoll = time.Second

// Supported reports whether this binary was built with 6in4/6to4 tunnel support and an active Protocol 41 backend.
func Supported() bool {
	return linkBackendSupported()
}

type interfaceAddress struct {
	ip    netip.Addr
	index int
}

// selectInterfaceIPv4 chooses a deterministic IPv4 address from addresses.
// When requirePublic is true (6to4 or 6in4+HE), only public (non-private) IPv4 addresses are accepted.
// Otherwise public IPv4 addresses are preferred, falling back to any unicast IPv4 (e.g. behind 1:1 NAT).
func selectInterfaceIPv4(addresses []net.Addr, preferred netip.Addr, exclude netip.Addr, requirePublic bool) (netip.Addr, error) {
	var publicBest, privateBest netip.Addr
	for _, a := range addresses {
		prefix, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr().Unmap()
		if !ip.Is4() || !ip.IsGlobalUnicast() || ip == exclude {
			continue
		}
		isPublic := IsPublicIPv4(ip)
		if requirePublic && !isPublic {
			continue
		}
		if ip == preferred {
			return ip, nil
		}
		if isPublic {
			if !publicBest.IsValid() || ip.Compare(publicBest) < 0 {
				publicBest = ip
			}
		} else if !privateBest.IsValid() || ip.Compare(privateBest) < 0 {
			privateBest = ip
		}
	}
	if publicBest.IsValid() {
		return publicBest, nil
	}
	if privateBest.IsValid() {
		return privateBest, nil
	}
	if requirePublic {
		return netip.Addr{}, fmt.Errorf("no usable public IPv4 address assigned")
	}
	return netip.Addr{}, fmt.Errorf("no usable unicast IPv4 address assigned")
}

func resolveInterfaceIPv4(name string, preferred, exclude netip.Addr, requirePublic bool) (interfaceAddress, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return interfaceAddress{}, fmt.Errorf("interface %s unavailable: %w", name, err)
	}
	if iface.Flags&net.FlagUp == 0 {
		return interfaceAddress{}, fmt.Errorf("interface %s is down", name)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return interfaceAddress{}, fmt.Errorf("read interface %s addresses: %w", name, err)
	}
	ip, err := selectInterfaceIPv4(addrs, preferred, exclude, requirePublic)
	if err != nil {
		return interfaceAddress{}, fmt.Errorf("interface %s: %w", name, err)
	}
	return interfaceAddress{ip: ip, index: iface.Index}, nil
}

func detectDefaultDevice() string {
	switch runtime.GOOS {
	case "linux", "android":
		out, err := exec.Command("ip", "r").CombinedOutput()
		if err != nil {
			return ""
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 4 && fields[0] == "default" {
				return fields[4]
			}
		}
	case "darwin", "freebsd", "openbsd", "netbsd", "dragonfly":
		out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
		if err != nil {
			return ""
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			line = strings.TrimSpace(line)
			if iface, ok := strings.CutPrefix(line, "interface:"); ok {
				return strings.TrimSpace(iface)
			}
		}
	case "windows":
		out, err := exec.Command("route", "print", "0.0.0.0").CombinedOutput()
		if err != nil {
			return ""
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 5 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
				if name := interfaceByIPv4(fields[3]); name != "" {
					return name
				}
			}
		}
	}
	return ""
}

func interfaceByIPv4(ipStr string) string {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil || !ip.Is4() {
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == ip {
				return iface.Name
			}
		}
	}
	return ""
}

type tunnelSession struct {
	stack   *Stack
	link    PacketLink
	address interfaceAddress
	cancel  context.CancelFunc
	done    chan struct{}
	err     error
}

func (s *tunnelSession) close() {
	s.cancel()
	<-s.done
	s.stack.CloseStack()
	_ = s.link.Close()
}

// Manager supervises a device-bound 6in4 or 6to4 tunnel, automatically rebuilding on IPv4 changes.
type Manager struct {
	name      string
	protocol  string
	device    string
	mtu       int
	peer      netip.Addr         // 6in4 peer IPv4
	inner     netip.Addr         // 6in4 inner IPv6
	sixToFour *sixToFourTemplate // non-nil for 6to4
	he        *heSettings        // optional, 6in4 only

	resolve func(name string, preferred, exclude netip.Addr, requirePublic bool) (interfaceAddress, error)
	open    func(local, peer netip.Addr, device string) (PacketLink, error)
	heFetch heFetch

	mu      sync.RWMutex
	current *tunnelSession

	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	stopOnce sync.Once
}

// New validates cfg and starts a supervised 6in4 or 6to4 tunnel endpoint.
func New(cfg Config) (Endpoint, error) {
	if !linkBackendSupported() {
		return nil, ErrUnsupportedBackend
	}
	return newManager(cfg, resolveInterfaceIPv4, openProtocol41Link, newHEFetcher())
}

func newManager(
	cfg Config,
	resolve func(name string, preferred, exclude netip.Addr, requirePublic bool) (interfaceAddress, error),
	open func(local, peer netip.Addr, device string) (PacketLink, error),
	fetch heFetch,
) (*Manager, error) {
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = defaultMTU
	}
	if mtu < minMTU || mtu > maxMTU {
		return nil, fmt.Errorf("tunnel MTU %d must be between %d and %d", mtu, minMTU, maxMTU)
	}

	device := strings.TrimSpace(cfg.Device)
	if device == "" {
		device = detectDefaultDevice()
	}
	if device == "" {
		return nil, fmt.Errorf("%s requires a network device", cfg.Protocol)
	}

	he, err := parseHEConfig(cfg.Settings, cfg.Protocol)
	if err != nil {
		return nil, err
	}

	var ip6addr string
	if cfg.Settings != nil {
		ip6addr = strings.TrimSpace(cfg.Settings.IP6Addr)
	}

	m := &Manager{
		name:     cfg.Name,
		protocol: cfg.Protocol,
		device:   device,
		mtu:      mtu,
		he:       he,
		resolve:  resolve,
		open:     open,
		heFetch:  fetch,
	}

	switch cfg.Protocol {
	case Protocol6in4:
		peer, err := netip.ParseAddr(strings.TrimSpace(cfg.Peer))
		if err != nil || !peer.Is4() || (!peer.IsGlobalUnicast() && !peer.IsLoopback()) {
			return nil, fmt.Errorf("6in4 requires a valid peer IPv4 address, got %q", cfg.Peer)
		}
		inner, err := ParseTunnelIPv6(ip6addr)
		if err != nil {
			return nil, fmt.Errorf("6in4: %w", err)
		}
		m.peer = peer
		m.inner = inner
	case Protocol6to4:
		tmpl, err := newSixToFourTemplate(strings.TrimSpace(cfg.Peer), ip6addr)
		if err != nil {
			return nil, err
		}
		m.sixToFour = tmpl
	default:
		return nil, fmt.Errorf("unsupported tunnel protocol %q", cfg.Protocol)
	}

	m.ctx, m.cancel = context.WithCancel(context.Background())

	// Attempt initial bring-up synchronously so ready interfaces work immediately.
	if err := m.refresh(); err != nil {
		slog.Warn("tunnel initial setup deferred, will retry", "name", m.name, "protocol", m.protocol, "device", m.device, "err", err)
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.watchLoop()
	}()

	if m.he != nil {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.he.monitor(m.ctx, m.currentLocalIPv4, m.heFetch)
		}()
	}

	return m, nil
}

func (m *Manager) activeSession() *tunnelSession {
	m.mu.RLock()
	sess := m.current
	m.mu.RUnlock()
	return sess
}

func (m *Manager) currentLocalIPv4() netip.Addr {
	if sess := m.activeSession(); sess != nil {
		return sess.address.ip
	}
	return netip.Addr{}
}

func (m *Manager) detach() *tunnelSession {
	m.mu.Lock()
	prev := m.current
	m.current = nil
	m.mu.Unlock()
	return prev
}

func (m *Manager) closeCurrent() {
	if prev := m.detach(); prev != nil {
		prev.close()
	}
}

func (m *Manager) refresh() error {
	m.mu.RLock()
	prev := m.current
	m.mu.RUnlock()

	var preferred netip.Addr
	if prev != nil {
		preferred = prev.address.ip
	}

	exclude := m.peer
	if m.sixToFour != nil {
		exclude = m.sixToFour.relay
	}
	requirePublic := m.sixToFour != nil || m.he != nil

	addr, err := m.resolve(m.device, preferred, exclude, requirePublic)
	if err != nil {
		m.closeCurrent()
		return err
	}

	if prev != nil && prev.address == addr {
		select {
		case <-prev.done:
			if prev.err != nil {
				slog.Warn("tunnel session stopped, restarting", "name", m.name, "protocol", m.protocol, "device", m.device, "err", prev.err)
			}
		default:
			return nil
		}
	}

	m.closeCurrent()

	var (
		local    = addr.ip
		peer     = m.peer
		inner    = m.inner
		bindPeer = m.peer
		stf      *SixToFourConfig
	)
	if m.sixToFour != nil {
		stf, err = m.sixToFour.addressing(local)
		if err != nil {
			return err
		}
		peer = stf.Relay
		inner = stf.Inner
		bindPeer = netip.Addr{} // 6to4 communicates with both direct 2002::/16 peers and the relay.
	}

	link, err := m.open(local, bindPeer, m.device)
	if err != nil {
		return err
	}

	st, err := NewStack(local, peer, inner, m.mtu, link, stf)
	if err != nil {
		_ = link.Close()
		return err
	}

	sessionCtx, cancel := context.WithCancel(m.ctx)
	sess := &tunnelSession{
		stack:   st,
		link:    link,
		address: addr,
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	go func() {
		sess.err = st.Run(sessionCtx)
		close(sess.done)
	}()

	m.mu.Lock()
	m.current = sess
	m.mu.Unlock()

	slog.Info("tunnel active", "name", m.name, "protocol", m.protocol, "device", m.device, "local_ipv4", local, "peer_ipv4", peer, "ipv6", inner, "mtu", m.mtu)
	return nil
}

func (m *Manager) watchLoop() {
	ticker := time.NewTicker(interfacePoll)
	defer ticker.Stop()

	lastErr := ""
	for {
		select {
		case <-m.ctx.Done():
			m.closeCurrent()
			return
		case <-ticker.C:
			if err := m.refresh(); err != nil {
				if msg := err.Error(); msg != lastErr {
					slog.Warn("tunnel waiting/retrying", "name", m.name, "protocol", m.protocol, "device", m.device, "err", msg)
					lastErr = msg
				}
			} else {
				lastErr = ""
			}
		}
	}
}

// DialTCP opens an IPv6 TCP connection via the active tunnel session.
func (m *Manager) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	sess := m.activeSession()
	if sess == nil {
		return nil, ErrNotReady
	}
	return sess.stack.DialTCP(ctx, addr)
}

// DialTCPWithSender opens an IPv6 TCP connection via the active tunnel session and returns a PacketSender.
func (m *Manager) DialTCPWithSender(ctx context.Context, addr netip.AddrPort, cfg packet.DialConfig) (net.Conn, packet.PacketSender, error) {
	sess := m.activeSession()
	if sess == nil {
		return nil, nil, ErrNotReady
	}
	return sess.stack.DialTCPWithSender(ctx, addr, cfg)
}

// DialUDP opens an IPv6 UDP connection via the active tunnel session.
func (m *Manager) DialUDP(addr netip.AddrPort) (net.Conn, error) {
	sess := m.activeSession()
	if sess == nil {
		return nil, ErrNotReady
	}
	return sess.stack.DialUDP(addr)
}

// LocalAddr returns the active tunnel's inner IPv6 address, or an invalid Addr if not ready.
func (m *Manager) LocalAddr() netip.Addr {
	if sess := m.activeSession(); sess != nil {
		return sess.stack.IPv6()
	}
	return netip.Addr{}
}

// Close stops the tunnel supervisor, HE updater, and active netstack session.
func (m *Manager) Close() error {
	m.stopOnce.Do(func() {
		m.cancel()
		m.wg.Wait()
	})
	return nil
}
