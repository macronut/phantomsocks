//go:build wireguard

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/tunnel"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

var hints = func() map[string]packet.Hints {
	m := maps.Clone(packet.ProxyDeviceHints())
	for _, name := range []string{"tcp-frag", "tls-frag", "tls-subfrag"} {
		m[name] = packet.TunnelHints()[name]
	}
	maps.Copy(m, packet.UDPHints())
	return m
}()

// Hints includes stream-level splitting and protocol-agnostic UDP hints.
func Hints() map[string]packet.Hints { return hints }

type endpoint struct {
	dev       *device.Device
	link      *link
	local     netip.Addr
	stop      chan struct{}
	closeOnce sync.Once
}

func NewOutbound(cfg tunnel.Config) (tunnel.Endpoint, error) {
	return NewOutboundVia(cfg, nil)
}

func NewOutboundVia(cfg tunnel.Config, dial DialUDP) (tunnel.Endpoint, error) {
	t := cfg.Settings
	if t == nil {
		return nil, errors.New("wireguard requires tunnel settings")
	}
	if cfg.Device != "" && (!strings.HasPrefix(cfg.Device, "@") || dial == nil) {
		return nil, errors.New("wireguard device binding is unsupported")
	}
	u, err := newDeviceConfig(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	peerID, err := u.addPeer(cfg.PublicKey, t.PresharedKey)
	if err != nil {
		return nil, err
	}
	if t.Keepalive < 0 || t.Keepalive > 65535 {
		return nil, errors.New("invalid keepalive")
	}
	mtu, err := normalizeMTU(cfg.MTU)
	if err != nil {
		return nil, err
	}
	ips, err := addresses(t.IP4Addr, t.IP6Addr, mtu, false)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		fmt.Fprintf(u, "allowed_ip=%s\n", netip.PrefixFrom(ip, 0).Masked())
	}
	sni := cfg.SNI
	if sni == "" {
		if host, _, err := net.SplitHostPort(cfg.Peer); err == nil {
			sni = host
		}
	}
	initOpts := packet.UDPOptions{
		Hints:      cfg.Hints.UDP,
		FakeTTL:    cfg.TTL,
		RestoreTTL: cfg.RestoreTTL,
		SNI:        sni,
	}
	var bind conn.Bind
	var addr netip.AddrPort
	if dial != nil {
		bind, addr, err = newOuterBind(cfg.Peer, dial, initOpts)
		if err != nil {
			return nil, err
		}
	} else {
		peer, err := net.ResolveUDPAddr("udp", cfg.Peer)
		if err != nil || peer.Port == 0 || peer.IP.IsUnspecified() || len(peer.IP) == 0 || strings.ContainsAny(peer.Zone, "\r\n") {
			return nil, errors.New("invalid WireGuard peer address")
		}
		addr = netip.AddrPortFrom(peer.AddrPort().Addr().Unmap(), uint16(peer.Port))
		if initOpts.Enabled() {
			localIP := netip.IPv4Unspecified()
			if addr.Addr().Is6() {
				localIP = netip.IPv6Unspecified()
			}
			bind = &addressBind{ip: localIP, initOpts: initOpts}
		} else {
			bind = conn.NewDefaultBind()
		}
	}
	keepalive := t.Keepalive
	kaRand := keepalive > 0 && cfg.Hints.UDP&packet.UDPHintRandKeepalive != 0
	if kaRand {
		keepalive = packet.JitteredKeepaliveSeconds(t.Keepalive)
	}
	fmt.Fprintf(u, "endpoint=%s\npersistent_keepalive_interval=%d\n", addr, keepalive)
	l, err := newOutboundLink(ips, mtu)
	if err != nil {
		return nil, err
	}
	l.pad = cfg.Hints.UDP&packet.UDPHintPadding != 0
	d, err := u.start(l, bind)
	if err != nil {
		return nil, err
	}
	stop := make(chan struct{})
	if kaRand {
		go jitterKeepaliveLoop(d, peerID, t.Keepalive, keepalive, stop)
	}
	return &endpoint{dev: d, link: l, local: ips[0], stop: stop}, nil
}

func jitterKeepaliveLoop(d *device.Device, peerID string, baseSec, initialSec int, stop <-chan struct{}) {
	wait := time.Duration(initialSec) * time.Second
	for {
		timer := time.NewTimer(wait)
		select {
		case <-stop:
			timer.Stop()
			return
		case <-timer.C:
		}
		next := packet.JitteredKeepaliveSeconds(baseSec)
		_ = d.IpcSet(fmt.Sprintf("public_key=%s\npersistent_keepalive_interval=%d\n", peerID, next))
		wait = time.Duration(next) * time.Second
	}
}

func (e *endpoint) LocalAddr() netip.Addr { return e.local }
func (e *endpoint) Close() error {
	e.closeOnce.Do(func() {
		if e.stop != nil {
			close(e.stop)
		}
		e.dev.Close()
	})
	return nil
}
func (e *endpoint) DialTCP(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
	c, err := gonet.DialContextTCP(ctx, e.link.s, tcpip.FullAddress{NIC: 1, Addr: a.Addr(), Port: a.Port()}, family(a.Addr()))
	if err != nil {
		return nil, err
	}
	return c, nil
}
func (e *endpoint) DialUDP(a netip.AddrPort) (net.Conn, error) {
	c, err := gonet.DialUDP(e.link.s, nil, &tcpip.FullAddress{NIC: 1, Addr: a.Addr(), Port: a.Port()}, family(a.Addr()))
	if err != nil {
		return nil, err
	}
	return c, nil
}
func (e *endpoint) DialTCPWithSender(ctx context.Context, a netip.AddrPort, _ packet.DialConfig) (net.Conn, packet.PacketSender, error) {
	c, err := e.DialTCP(ctx, a)
	return c, nil, err
}
func (e *endpoint) DialTCPFastOpen(context.Context, netip.AddrPort, packet.DialConfig, []byte) (net.Conn, int, packet.PacketSender, error) {
	return nil, 0, nil, errors.New("WireGuard does not support TCP Fast Open")
}
