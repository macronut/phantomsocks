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
	return m
}()

// Hints includes stream-level splitting supported by the shared tunnel writer.
func Hints() map[string]packet.Hints { return hints }

type endpoint struct {
	dev   *device.Device
	link  *link
	local netip.Addr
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
	if _, err = u.addPeer(cfg.PublicKey, t.PresharedKey); err != nil {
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
	var bind conn.Bind
	var addr netip.AddrPort
	if dial != nil {
		bind, addr, err = newOuterBind(cfg.Peer, dial)
		if err != nil {
			return nil, err
		}
	} else {
		peer, err := net.ResolveUDPAddr("udp", cfg.Peer)
		if err != nil || peer.Port == 0 || peer.IP.IsUnspecified() || len(peer.IP) == 0 || strings.ContainsAny(peer.Zone, "\r\n") {
			return nil, errors.New("invalid WireGuard peer address")
		}
		addr = netip.AddrPortFrom(peer.AddrPort().Addr().Unmap(), uint16(peer.Port))
		bind = conn.NewDefaultBind()
	}
	fmt.Fprintf(u, "endpoint=%s\npersistent_keepalive_interval=%d\n", addr, t.Keepalive)
	l, err := newOutboundLink(ips, mtu)
	if err != nil {
		return nil, err
	}
	d, err := u.start(l, bind)
	if err != nil {
		return nil, err
	}
	return &endpoint{d, l, ips[0]}, nil
}

func (e *endpoint) LocalAddr() netip.Addr { return e.local }
func (e *endpoint) Close() error          { e.dev.Close(); return nil }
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
