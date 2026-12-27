package resolver

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/quic"
	"github.com/macronut/phantomsocks/internal/tlsutil"
)

const negativeCacheTTL int64 = 60

func init() {
	masque.DefaultPacketConnOpener = OpenOuterQUICPacketConn
	masque.DefaultStreamConnOpener = OpenOuterTCPConn
}

// TCPDialer dials an outbound TCP connection for DNS-over-TCP, DoT, or DoH queries.
// It is registered by internal/proxy at package initialization.
var TCPDialer func(outbound *config.Outbound, host string, port int, payload []byte, offset, length int) (net.Conn, error)

// UDPDialer dials an outbound UDP connection (e.g. SOCKS5 UDP relay) for DNS-over-UDP queries.
// It is registered by internal/proxy at package initialization.
var UDPDialer func(outbound *config.Outbound, host string, port int) (net.Conn, error)

func isDirectTunnelOutbound(ob *config.Outbound) bool {
	return ob != nil && ob.UsesTunnel() && !ob.IsProxyProtocol() &&
		ob.Protocol != config.ProtocolNAT64 && ob.Protocol != config.ProtocolRedirect
}

func isDirectProto41Outbound(ob *config.Outbound) bool {
	return isDirectTunnelOutbound(ob) && ob.UsesProto41Tunnel()
}

// An implicit route to a proxy server must not re-enter the WireGuard
// tunnel whose own encrypted datagrams depend on that proxy.
func wireGuardDependsOn(ob *config.Outbound, host string, port int) bool {
	base := ob.TunnelBase()
	if base == nil || base.Protocol != config.ProtocolWireGuard {
		return false
	}
	for hop := base.DeviceOutbound; hop != nil; hop = hop.DeviceOutbound {
		if hop.Protocol != config.ProtocolHTTP && hop.Protocol != config.ProtocolConnectIP {
			continue
		}
		raw := strings.TrimSpace(hop.Address)
		if !strings.Contains(raw, "://") {
			scheme := "https"
			if hop.Protocol == config.ProtocolHTTP && !hop.IsHTTPSProxy() && !hop.IsHTTP2Proxy() && !hop.IsHTTP3Proxy() {
				scheme = "http"
			}
			raw = scheme + "://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(u.Hostname(), host) {
			continue
		}
		p := u.Port()
		if p == "" {
			if u.Scheme == "http" {
				p = "80"
			} else {
				p = "443"
			}
		}
		if p == strconv.Itoa(port) {
			return true
		}
	}
	return false
}
func isQUICOutbound(ob *config.Outbound) bool {
	return ob != nil && (ob.UsesConnectIPTunnel() || ob.IsHTTP3Proxy())
}

func isProxyOutbound(ob *config.Outbound) bool {
	return ob != nil && ob.Protocol != config.ProtocolDirect && !isDirectTunnelOutbound(ob)
}

func tunnelAddrPort(ob *config.Outbound, ip net.IP, port int) (netip.AddrPort, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.AddrPort{}, false
	}
	addr = addr.Unmap()
	if !ob.TunnelAcceptsAddr(addr) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, uint16(port)), true
}

func formatIPWithZone(ip net.IP, zone string) string {
	if zone != "" {
		return ip.String() + "%" + zone
	}
	return ip.String()
}

func resolveDNSIP(ctx context.Context, host string, preferIPv6 bool) (net.IP, string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, "", nil
	}
	if rec := dns.LoadCache(host); rec != nil {
		now := time.Now().Unix()
		dns.RecordMutex.RLock()
		var chosen net.IP
		pick := func(hint *dns.RecordAddresses) net.IP {
			if hint != nil && len(hint.Addresses) > 0 && (hint.TTL == 0 || hint.TTL > now) {
				return bytes.Clone(hint.Addresses[0])
			}
			return nil
		}
		if preferIPv6 {
			if chosen = pick(rec.IPv6Hint); chosen == nil {
				chosen = pick(rec.IPv4Hint)
			}
		} else {
			if chosen = pick(rec.IPv4Hint); chosen == nil {
				chosen = pick(rec.IPv6Hint)
			}
		}
		dns.RecordMutex.RUnlock()
		if chosen != nil {
			return chosen, "", nil
		}
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, "", err
	}
	if len(ips) == 0 {
		return nil, "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if preferIPv6 {
		for _, ipa := range ips {
			if ipa.IP.To4() == nil {
				return ipa.IP, ipa.Zone, nil
			}
		}
	}
	return ips[0].IP, ips[0].Zone, nil
}

func resolveDNSEndpoint(ctx context.Context, address, serverName, defaultPort string) (*config.Outbound, net.IP, string, int, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		if defaultPort == "" {
			return nil, nil, "", 0, err
		}
		host = address
		if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
			host = host[1 : len(host)-1]
		}
		portStr = defaultPort
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		return nil, nil, "", 0, err
	}

	outbound := matchDNSOutbound(address, serverName, nil)
	preferIPv6 := isDirectProto41Outbound(outbound) ||
		(outbound != nil && outbound.Hints.IP&config.IPHintIPv6 != 0 && outbound.Hints.IP&config.IPHintIPv4 == 0)

	ip, zone, err := resolveDNSIP(ctx, host, preferIPv6)
	if err != nil {
		return nil, nil, "", 0, err
	}
	outbound = matchDNSOutbound(address, serverName, ip)
	return outbound, ip, zone, port, nil
}

type connectedPacketConn struct {
	net.Conn
	peer net.Addr
}

func (c *connectedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		return 0, nil, err
	}
	return n, c.peer, nil
}

func (c *connectedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Conn.Write(p)
}

func dialDNSUDP(ctx context.Context, address string) (net.Conn, error) {
	outbound, ip, zone, port, err := resolveDNSEndpoint(ctx, address, "", "53")
	if err != nil {
		return nil, err
	}
	if isDirectTunnelOutbound(outbound) {
		if ap, ok := tunnelAddrPort(outbound, ip, port); ok {
			ep := outbound.TunnelEndpoint()
			if ep == nil {
				return nil, errors.New("tunnel outbound not initialized")
			}
			return ep.DialUDP(ap)
		}
	}
	if outbound != nil && (outbound.Protocol == config.ProtocolSOCKS5 || outbound.Protocol == config.ProtocolNAT64 || outbound.SupportsConnectUDP()) && UDPDialer != nil {
		return UDPDialer(outbound, ip.String(), port)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return dialer.DialContext(ctx, "udp", net.JoinHostPort(formatIPWithZone(ip, zone), strconv.Itoa(port)))
}

func dialDNSTCP(address string, payload []byte) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	outbound, ip, zone, port, err := resolveDNSEndpoint(ctx, address, "", "53")
	if err != nil {
		return nil, err
	}
	if isDirectTunnelOutbound(outbound) {
		if ap, ok := tunnelAddrPort(outbound, ip, port); ok {
			ep := outbound.TunnelEndpoint()
			if ep == nil {
				return nil, errors.New("tunnel outbound not initialized")
			}
			if TCPDialer != nil {
				return TCPDialer(outbound, ip.String(), port, payload, 2, len(payload)-2)
			}
			conn, err := ep.DialTCP(ctx, ap)
			if err != nil {
				return nil, err
			}
			if _, err = conn.Write(payload); err != nil {
				conn.Close()
				return nil, err
			}
			return conn, nil
		}
	}
	if !isDirectTunnelOutbound(outbound) && outbound != nil && TCPDialer != nil {
		return TCPDialer(outbound, ip.String(), port, payload, 2, len(payload)-2)
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(formatIPWithZone(ip, zone), strconv.Itoa(port)), 5*time.Second)
	if err == nil {
		_, err = conn.Write(payload)
	}
	return conn, err
}

func dialDNSTFO(addr *net.TCPAddr, payload []byte) (net.Conn, error) {
	outbound := matchDNSOutbound(addr.String(), "", addr.IP)
	if isDirectProto41Outbound(outbound) {
		if ap, ok := tunnelAddrPort(outbound, addr.IP, addr.Port); ok {
			ep := outbound.TunnelEndpoint()
			if ep == nil {
				return nil, errors.New("tunnel outbound not initialized")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cfg := outbound.DialConfig()
			cfg.TCPHint |= config.TCPHintTFO
			conn, tfoSent, _, err := ep.DialTCPFastOpen(ctx, ap, cfg, payload)
			if err != nil {
				return nil, err
			}
			if len(payload) > 0 && tfoSent <= 0 {
				conn.Close()
				return nil, packet.ErrFastOpenFailed
			}
			if tfoSent < len(payload) {
				if _, err := conn.Write(payload[tfoSent:]); err != nil {
					conn.Close()
					return nil, err
				}
			}
			return conn, nil
		}
	}

	backend := packet.Current()
	if backend.SupportsTFOInjection() {
		cfg := packet.DialConfig{
			Timeout: 5000,
			TCPHint: config.TCPHintTFO,
		}
		conn, synPacket, err := backend.DialConnInfo(nil, addr, cfg, payload)
		if err != nil {
			return nil, err
		}
		if len(payload) > 0 && !synPacket.TFOInjected() {
			conn.Close()
			time.Sleep(50 * time.Millisecond)
			conn, synPacket, err = backend.DialConnInfo(nil, addr, cfg, payload)
			if err != nil {
				return nil, err
			}
			if !synPacket.TFOInjected() {
				conn.Close()
				return nil, packet.ErrFastOpenFailed
			}
		}
		return conn, nil
	}

	const timeout = 5 * time.Second
	conn, err := packet.DialWithOption(nil, addr, 0, 0, true, false, timeout)
	if err != nil {
		return nil, err
	}
	conn, err = packet.EnsureFastOpen(conn, nil, addr, 0, 0, false, timeout)
	if err != nil {
		return nil, err
	}
	if _, err = conn.Write(payload); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func shouldUseStreamHints(ob *config.Outbound) bool {
	if ob == nil || TCPDialer == nil {
		return false
	}
	return ob.Hints.TCP&(config.TCPHintModify|config.TCPHintDF|config.TCPHintSYNX2) != 0 ||
		ob.Hints.TLS&config.TLSHintRecordFrag != 0
}

type deferredHintConn struct {
	outbound *config.Outbound
	host     string
	port     int
	remote   net.Addr

	dialMu        sync.Mutex
	mu            sync.Mutex
	conn          net.Conn
	closed        bool
	dialed        chan struct{}
	dialedOnce    sync.Once
	readDeadline  time.Time
	writeDeadline time.Time
}

func newDeferredHintConn(outbound *config.Outbound, host string, port int) *deferredHintConn {
	return &deferredHintConn{
		outbound: outbound,
		host:     host,
		port:     port,
		remote:   &net.TCPAddr{IP: net.ParseIP(host), Port: port},
		dialed:   make(chan struct{}),
	}
}

func (c *deferredHintConn) markDialed() {
	c.dialedOnce.Do(func() { close(c.dialed) })
}

func (c *deferredHintConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if conn := c.conn; conn != nil {
		c.mu.Unlock()
		return conn.Write(b)
	}
	c.mu.Unlock()

	c.dialMu.Lock()
	defer c.dialMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if conn := c.conn; conn != nil {
		c.mu.Unlock()
		return conn.Write(b)
	}
	c.mu.Unlock()

	payload := b
	offset, length, _ := tlsutil.GetSNI(b)
	if c.outbound.Hints.TLS&config.TLSHintRecordFrag != 0 {
		payload, offset = tlsutil.FragmentClientHello(payload, offset, length, tlsutil.FragmentOptions{
			SplitSNI:     c.outbound.Hints.TLS&config.TLSHintFrag != 0,
			SubHeader:    c.outbound.Hints.TLS&config.TLSHintSubFrag != 0,
			DiffVersions: c.outbound.Hints.TLS&config.TLSHintDiffVer != 0,
		})
	}

	conn, err := TCPDialer(c.outbound, c.host, c.port, payload, offset, length)
	if err != nil {
		return 0, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		conn.Close()
		return 0, net.ErrClosed
	}
	if !c.readDeadline.IsZero() {
		_ = conn.SetReadDeadline(c.readDeadline)
	}
	if !c.writeDeadline.IsZero() {
		_ = conn.SetWriteDeadline(c.writeDeadline)
	}
	c.conn = conn
	c.markDialed()
	c.mu.Unlock()
	return len(b), nil
}

func (c *deferredHintConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	if conn := c.conn; conn != nil {
		c.mu.Unlock()
		return conn.Read(b)
	}
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.mu.Unlock()

	<-c.dialed

	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return 0, net.ErrClosed
	}
	return conn.Read(b)
}

func (c *deferredHintConn) Close() error {
	c.mu.Lock()
	c.closed = true
	conn := c.conn
	c.markDialed()
	c.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (c *deferredHintConn) LocalAddr() net.Addr {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.LocalAddr()
	}
	return &net.TCPAddr{}
}

func (c *deferredHintConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.RemoteAddr()
	}
	return c.remote
}

func (c *deferredHintConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.SetDeadline(t)
	}
	return nil
}

func (c *deferredHintConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.SetReadDeadline(t)
	}
	return nil
}

func (c *deferredHintConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return nil
}

func dialDNSStream(ctx context.Context, address, serverName string) (net.Conn, error) {
	outbound, ip, zone, port, err := resolveDNSEndpoint(ctx, address, serverName, "")
	if err != nil {
		return nil, err
	}
	if isDirectTunnelOutbound(outbound) {
		if ap, ok := tunnelAddrPort(outbound, ip, port); ok {
			ep := outbound.TunnelEndpoint()
			if ep == nil {
				return nil, errors.New("tunnel outbound not initialized")
			}
			if !outbound.TunnelBase().ConnectIPUsesHTTP2() && shouldUseStreamHints(outbound) {
				return newDeferredHintConn(outbound, ip.String(), port), nil
			}
			return ep.DialTCP(ctx, ap)
		}
	}
	if !isDirectTunnelOutbound(outbound) && !outbound.IsHTTP2Proxy() && !outbound.IsHTTP3Proxy() && shouldUseStreamHints(outbound) {
		return newDeferredHintConn(outbound, ip.String(), port), nil
	}
	if isProxyOutbound(outbound) && TCPDialer != nil {
		return TCPDialer(outbound, ip.String(), port, nil, 0, 0)
	}
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return dialer.DialContext(ctx, "tcp", net.JoinHostPort(formatIPWithZone(ip, zone), strconv.Itoa(port)))
}

func matchDNSOutbound(address, serverName string, resolvedIP net.IP) *config.Outbound {
	profile := config.DefaultProfile
	if profile == nil {
		return config.DefaultOutbound
	}

	matchIP := func(ip net.IP) *config.Outbound {
		if ip == nil {
			return nil
		}
		if ob, _ := profile.GetOutbound(ip.String()); ob != nil && ob != config.DefaultOutbound {
			return ob
		}
		return profile.GetOutboundByIP(ip)
	}

	host := address
	if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	} else {
		host = netutil.CleanHost(host)
	}

	if ip := net.ParseIP(host); ip != nil {
		ob := matchIP(ip)
		if ob != nil && ob != config.DefaultOutbound {
			return ob
		}
		if serverName != "" && net.ParseIP(serverName) == nil {
			if domainOb, _ := profile.GetOutbound(serverName); domainOb != nil && domainOb != config.DefaultOutbound {
				return domainOb
			}
		}
		return ob
	}

	ob, _ := profile.GetOutbound(host)
	if ob != nil && ob != config.DefaultOutbound {
		return ob
	}
	if resolvedIP != nil {
		if ipOb := matchIP(resolvedIP); ipOb != nil {
			return ipOb
		}
	}
	return ob
}

func dialDNSQUIC(ctx context.Context, address, serverName, defaultPort string) (net.PacketConn, *net.UDPAddr, error) {
	outbound, ip, zone, port, err := resolveDNSEndpoint(ctx, address, serverName, defaultPort)
	if err != nil {
		return nil, nil, err
	}
	remoteAddr := &net.UDPAddr{IP: ip, Port: port, Zone: zone}

	var pconn net.PacketConn
	if isDirectTunnelOutbound(outbound) {
		if ap, ok := tunnelAddrPort(outbound, ip, port); ok {
			ep := outbound.TunnelEndpoint()
			if ep == nil {
				return nil, nil, errors.New("tunnel outbound not initialized")
			}
			conn, err := ep.DialUDP(ap)
			if err != nil {
				return nil, nil, err
			}
			pconn = &connectedPacketConn{Conn: conn, peer: remoteAddr}
		}
	} else if outbound != nil && (outbound.SupportsConnectUDP() || outbound.Protocol == config.ProtocolNAT64) && UDPDialer != nil {
		conn, err := UDPDialer(outbound, ip.String(), port)
		if err != nil {
			return nil, nil, err
		}
		pconn = &connectedPacketConn{Conn: conn, peer: remoteAddr}
	}
	if pconn == nil {
		network := "udp6"
		if ip.To4() != nil {
			network = "udp4"
		}
		pconn, err = net.ListenPacket(network, ":0")
		if err != nil {
			return nil, nil, err
		}
	}
	if outbound != nil && outbound.Hints.QUIC&config.QUICHintModify != 0 {
		pconn = quic.WrapPacketConn(pconn, outbound.QUICWriteOptions(), outbound.Hints.QUIC&config.QUICHintFrag != 0)
	}
	return pconn, remoteAddr, nil
}

func lookupExplicitDeviceOutbound(device string) (*config.Outbound, bool, error) {
	if !strings.HasPrefix(device, "@") {
		return nil, false, nil
	}
	ob := config.GetOutboundByName(strings.TrimPrefix(device, "@"))
	if ob == nil {
		return nil, true, fmt.Errorf("unknown outer outbound %q", device)
	}
	return ob, true, nil
}

func isOuterTCPRecursive(ob *config.Outbound) bool {
	return ob != nil && (ob.UsesConnectIPTunnel() || ob.IsHTTP2Proxy() || ob.IsHTTP3Proxy())
}

func mergeOuterTCPOpts(dst *config.Outbound, opts masque.OuterTCPConfig) {
	if dst.MTU == 0 {
		dst.MTU = opts.MTU
	}
	if dst.TTL == 0 {
		dst.TTL = opts.TTL
	}
	if dst.MaxTTL == 0 {
		dst.MaxTTL = opts.MaxTTL
	}
	if dst.Timeout == 0 || dst.Timeout == 65535 {
		dst.Timeout = opts.Timeout
	}
	if dst.Hints.TCP&(config.TCPHintModify|config.TCPHintDF|config.TCPHintSYNX2) == 0 {
		dst.Hints.TCP |= opts.TCPHint
	}
	if dst.Hints.TLS&config.TLSHintRecordFrag == 0 {
		dst.Hints.TLS |= opts.TLSHint & config.TLSHintRecordFrag
	}
}

func dialOuterUDPProxy(outerOb *config.Outbound, host string, port int, resolvedIP net.IP, zone string) (net.PacketConn, *net.UDPAddr, error) {
	if UDPDialer == nil {
		return nil, nil, errors.New("UDP dialer not initialized")
	}
	targetHost := host
	var remoteAddr *net.UDPAddr
	if resolvedIP != nil {
		targetHost = resolvedIP.String()
		remoteAddr = &net.UDPAddr{IP: resolvedIP, Port: port, Zone: zone}
	} else if parsed := net.ParseIP(host); parsed != nil {
		remoteAddr = &net.UDPAddr{IP: parsed, Port: port}
	} else if outerOb.Protocol == config.ProtocolSOCKS5 && outerOb.DNS != nil {
		_, ips := NSLookup(outerOb, host, 0)
		if len(ips) == 0 {
			return nil, nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		targetHost = ips[0].String()
		remoteAddr = &net.UDPAddr{IP: ips[0], Port: port}
	} else {
		// Remote domain resolution on the UDP proxy (e.g. SOCKS5 ATYP=0x03 or CONNECT-UDP).
		// connectedPacketConn returns this synthetic peer addr for ReadFrom matching.
		remoteAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	}
	conn, err := UDPDialer(outerOb, targetHost, port)
	if err != nil {
		return nil, nil, err
	}
	return &connectedPacketConn{Conn: conn, peer: remoteAddr}, remoteAddr, nil
}

// OpenOuterQUICPacketConn resolves host:port through profiles/DNS cache (or an explicit
// "@<outbound>" device reference) and opens a UDP PacketConn for an outer QUIC proxy
// or tunnel connection, applying device binding and QUIC Initial options when backed
// by a host NIC or userspace tunnel (never re-applying packet modification on top of
// an application-layer proxy).
func OpenOuterQUICPacketConn(
	ctx context.Context,
	host string,
	port int,
	device string,
	quicOpts quic.WriteOptions,
	quicFrag bool,
) (net.PacketConn, *net.UDPAddr, error) {
	outerOb, explicit, err := lookupExplicitDeviceOutbound(device)
	if err != nil {
		return nil, nil, err
	}
	if explicit {
		if !outerOb.SupportsOuterUDP() {
			return nil, nil, fmt.Errorf("outer outbound %q does not support UDP/QUIC", device)
		}
		device = ""
	}

	address := net.JoinHostPort(host, strconv.Itoa(port))
	if !explicit {
		outerOb = matchDNSOutbound(address, host, nil)
		if isQUICOutbound(outerOb) || wireGuardDependsOn(outerOb, host, port) {
			outerOb = nil
		}
	}

	if outerOb != nil && outerOb.IsProxyProtocol() && outerOb.SupportsOuterUDP() {
		return dialOuterUDPProxy(outerOb, host, port, nil, "")
	}

	preferIPv6 := isDirectProto41Outbound(outerOb) ||
		(outerOb != nil && outerOb.Hints.IP&config.IPHintIPv6 != 0 && outerOb.Hints.IP&config.IPHintIPv4 == 0)

	ip, zone, err := resolveDNSIP(ctx, host, preferIPv6)
	if err != nil {
		return nil, nil, err
	}
	if !explicit {
		if matched := matchDNSOutbound(address, host, ip); matched != nil && !isQUICOutbound(matched) && !wireGuardDependsOn(matched, host, port) {
			outerOb = matched
		}
	}

	if outerOb != nil && outerOb.IsProxyProtocol() && outerOb.SupportsOuterUDP() {
		return dialOuterUDPProxy(outerOb, host, port, ip, zone)
	}

	remoteAddr := &net.UDPAddr{IP: ip, Port: port, Zone: zone}
	if device == "" && outerOb != nil {
		device = outerOb.PhysicalDevice()
	}
	if !quicFrag && quicOpts == (quic.WriteOptions{}) && outerOb != nil && outerOb.Hints.QUIC&config.QUICHintModify != 0 {
		quicOpts = outerOb.QUICWriteOptions()
		quicFrag = outerOb.Hints.QUIC&config.QUICHintFrag != 0
	}

	var pconn net.PacketConn
	if isDirectTunnelOutbound(outerOb) {
		if ap, ok := tunnelAddrPort(outerOb, ip, port); ok {
			ep := outerOb.TunnelEndpoint()
			if ep == nil {
				return nil, nil, errors.New("tunnel outbound not initialized")
			}
			conn, err := ep.DialUDP(ap)
			if err != nil {
				return nil, nil, err
			}
			pconn = &connectedPacketConn{Conn: conn, peer: remoteAddr}
		}
	} else if outerOb != nil && (outerOb.Protocol == config.ProtocolNAT64 || outerOb.Protocol == config.ProtocolRedirect) && UDPDialer != nil {
		conn, err := UDPDialer(outerOb, ip.String(), port)
		if err != nil {
			return nil, nil, err
		}
		pconn = &connectedPacketConn{Conn: conn, peer: remoteAddr}
	}
	if pconn == nil {
		network := "udp6"
		if ip.To4() != nil {
			network = "udp4"
		}
		listenAddr := ":0"
		if device != "" {
			localTCP, err := netutil.GetLocalTCPAddr(device, ip.To4() == nil)
			if err != nil {
				return nil, nil, err
			}
			listenAddr = net.JoinHostPort(localTCP.IP.String(), "0")
		}
		pconn, err = net.ListenPacket(network, listenAddr)
		if err != nil {
			return nil, nil, err
		}
	}
	if quicFrag || quicOpts != (quic.WriteOptions{}) {
		pconn = quic.WrapPacketConn(pconn, quicOpts, quicFrag)
	}
	return pconn, remoteAddr, nil
}

// OpenOuterTCPConn resolves host:port through profiles/DNS cache (or an explicit
// "@<outbound>" device reference) and opens an outer TCP/stream connection for an
// HTTP/1.1, HTTP/2, or CONNECT-IP outbound, applying TCP/TLS hints only on physical
// NIC or userspace-tunnel hops (never re-applying packet modification on top of an
// application-layer proxy).
func OpenOuterTCPConn(
	ctx context.Context,
	host string,
	port int,
	opts masque.OuterTCPConfig,
) (net.Conn, error) {
	outerOb, explicit, err := lookupExplicitDeviceOutbound(opts.Device)
	if err != nil {
		return nil, err
	}
	physDevice := opts.Device
	if explicit {
		physDevice = ""
	}

	address := net.JoinHostPort(host, strconv.Itoa(port))
	if !explicit {
		outerOb = matchDNSOutbound(address, host, nil)
		if isOuterTCPRecursive(outerOb) || wireGuardDependsOn(outerOb, host, port) {
			outerOb = nil
		}
	}

	if outerOb != nil && outerOb.IsProxyProtocol() {
		if TCPDialer == nil {
			return nil, errors.New("TCP dialer not initialized")
		}
		return TCPDialer(outerOb, host, port, nil, 0, 0)
	}

	preferIPv6 := isDirectProto41Outbound(outerOb) ||
		(outerOb != nil && outerOb.Hints.IP&config.IPHintIPv6 != 0 && outerOb.Hints.IP&config.IPHintIPv4 == 0)

	ip, zone, err := resolveDNSIP(ctx, host, preferIPv6)
	if err != nil {
		return nil, err
	}
	if !explicit {
		if matched := matchDNSOutbound(address, host, ip); matched != nil && !isOuterTCPRecursive(matched) && !wireGuardDependsOn(matched, host, port) {
			outerOb = matched
		}
	}

	if outerOb != nil && (outerOb.IsProxyProtocol() || outerOb.Protocol == config.ProtocolNAT64 || outerOb.Protocol == config.ProtocolRedirect) && TCPDialer != nil {
		return TCPDialer(outerOb, ip.String(), port, nil, 0, 0)
	}

	if isDirectTunnelOutbound(outerOb) {
		if ap, ok := tunnelAddrPort(outerOb, ip, port); ok {
			ep := outerOb.TunnelEndpoint()
			if ep == nil {
				return nil, errors.New("tunnel outbound not initialized")
			}
			dialOb := *outerOb
			if opts.MTU != 0 {
				dialOb.MTU = opts.MTU
			}
			if opts.TTL != 0 {
				dialOb.TTL = opts.TTL
			}
			if opts.MaxTTL != 0 {
				dialOb.MaxTTL = opts.MaxTTL
			}
			if opts.Timeout != 0 && opts.Timeout != 65535 {
				dialOb.Timeout = opts.Timeout
			}
			if opts.TCPHint&(config.TCPHintModify|config.TCPHintDF|config.TCPHintSYNX2) != 0 {
				dialOb.Hints.TCP = opts.TCPHint
			}
			if opts.TLSHint&config.TLSHintRecordFrag != 0 {
				dialOb.Hints.TLS = (dialOb.Hints.TLS &^ config.TLSHintRecordFrag) | (opts.TLSHint & config.TLSHintRecordFrag)
			}
			if shouldUseStreamHints(&dialOb) {
				return newDeferredHintConn(&dialOb, ip.String(), port), nil
			}
			return ep.DialTCP(ctx, ap)
		}
	}

	directOb := &config.Outbound{
		Protocol: config.ProtocolDirect,
		Device:   physDevice,
		MTU:      opts.MTU,
		TTL:      opts.TTL,
		MaxTTL:   opts.MaxTTL,
		Timeout:  opts.Timeout,
		Hints: config.Hints{
			TCP: opts.TCPHint,
			TLS: opts.TLSHint,
		},
	}
	if outerOb != nil {
		if directOb.Device == "" {
			directOb.Device = outerOb.PhysicalDevice()
		}
		mergeOuterTCPOpts(directOb, masque.OuterTCPConfig{
			MTU:     outerOb.MTU,
			TTL:     outerOb.TTL,
			MaxTTL:  outerOb.MaxTTL,
			Timeout: outerOb.Timeout,
			TCPHint: outerOb.Hints.TCP,
			TLSHint: outerOb.Hints.TLS,
		})
	}
	if directOb.Timeout == 0 || directOb.Timeout == 65535 {
		directOb.Timeout = 10000
	}

	if shouldUseStreamHints(directOb) {
		return newDeferredHintConn(directOb, ip.String(), port), nil
	}

	dialer := &net.Dialer{
		Timeout:   time.Millisecond * time.Duration(directOb.Timeout),
		KeepAlive: 30 * time.Second,
	}
	if directOb.Device != "" {
		localTCP, err := netutil.GetLocalTCPAddr(directOb.Device, ip.To4() == nil)
		if err != nil {
			return nil, err
		}
		dialer.LocalAddr = localTCP
	}
	return dialer.DialContext(ctx, "tcp", net.JoinHostPort(formatIPWithZone(ip, zone), strconv.Itoa(port)))
}

func preferDNSHTTP3(address, serverName string) bool {
	if ob := matchDNSOutbound(address, serverName, nil); ob != nil && ob.Hints.HTTP&config.HTTPHintHTTP3 != 0 {
		return true
	}
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	} else {
		host = netutil.CleanHost(host)
	}
	if net.ParseIP(host) == nil {
		if rec := dns.LoadCache(host); rec != nil {
			now := time.Now().Unix()
			dns.RecordMutex.RLock()
			var ips []string
			for _, list := range []*dns.RecordAddresses{rec.IPv4Hint, rec.IPv6Hint} {
				if list == nil || (list.TTL != 0 && list.TTL <= now) {
					continue
				}
				for _, ip := range list.Addresses {
					ips = append(ips, ip.String())
				}
			}
			dns.RecordMutex.RUnlock()
			for _, ipStr := range ips {
				if ob := matchDNSOutbound(ipStr, serverName, nil); ob != nil && ob.Hints.HTTP&config.HTTPHintHTTP3 != 0 {
					return true
				}
			}
		}
	}
	return false
}

var (
	dnsDialers = &dns.Dialers{
		DialUDP:        dialDNSUDP,
		DialTCP:        dialDNSTCP,
		DialTFO:        dialDNSTFO,
		DialStream:     dialDNSStream,
		OpenPacketConn: dialDNSQUIC,
		PreferHTTP3:    preferDNSHTTP3,
	}
	dnsSingleflight singleflight.Group
)

func upstreamLookupDedup(upstream *dns.Upstream, queryName string, qtype uint16, request []byte) ([]byte, error) {
	addrKey := upstream.Address
	if upstream.URL != nil {
		addrKey = upstream.URL.String()
	}
	key := addrKey + "\x00" + upstream.Options.DedupKey() + "\x00" + queryName + "\x00" + strconv.Itoa(int(qtype))
	v, err, _ := dnsSingleflight.Do(key, func() (any, error) {
		return upstream.Lookup(request, dnsDialers)
	})
	if err != nil {
		return nil, err
	}
	resp, _ := v.([]byte)
	return resp, nil
}

// NSLookup resolves name using outbound's DNS settings and returns its FakeIP index and IPs.
func NSLookup(outbound *config.Outbound, name string, qtype uint16) (uint32, []net.IP) {
	ipHint := outbound.Hints.IP

	if qtype == 0 {
		ipv4 := ipHint&config.IPHintIPv4 != 0
		ipv6 := ipHint&config.IPHintIPv6 != 0
		if outbound.Protocol == config.ProtocolNAT64 {
			qtype = 1
		} else if outbound.UsesProto41Tunnel() {
			qtype = 28
		} else if ipv4 == ipv6 {
			type lookupRes struct {
				idx   uint32
				addrs []net.IP
			}
			ch4 := make(chan lookupRes, 1)
			ch6 := make(chan lookupRes, 1)
			go func() {
				idx, addrs := NSLookup(outbound, name, 1)
				ch4 <- lookupRes{idx: idx, addrs: addrs}
			}()
			go func() {
				idx, addrs := NSLookup(outbound, name, 28)
				ch6 <- lookupRes{idx: idx, addrs: addrs}
			}()

			select {
			case r6 := <-ch6:
				if len(r6.addrs) != 0 {
					return r6.idx, r6.addrs
				}
				r4 := <-ch4
				return cmp.Or(r6.idx, r4.idx), r4.addrs
			case r4 := <-ch4:
				if len(r4.addrs) == 0 {
					r6 := <-ch6
					return cmp.Or(r6.idx, r4.idx), r6.addrs
				}
				// Give IPv6 a brief head start (50ms) so fast IPv6 is still preferred without blocking on slow AAAA.
				timer := time.NewTimer(50 * time.Millisecond)
				select {
				case r6 := <-ch6:
					timer.Stop()
					if len(r6.addrs) != 0 {
						return r6.idx, r6.addrs
					}
					return cmp.Or(r6.idx, r4.idx), r4.addrs
				case <-timer.C:
					return r4.idx, r4.addrs
				}
			}
		} else if ipv6 {
			qtype = 28
		} else {
			qtype = 1
		}
	}

	records := dns.LoadCache(name)
	if records == nil {
		records = new(dns.Records)
		if top := dns.LoadParentCache(name); top != nil {
			dns.RecordMutex.RLock()
			*records = *top
			dns.RecordMutex.RUnlock()
		}
		dns.StoreCache(name, records)
	}

	now := time.Now().Unix()
	dns.RecordMutex.RLock()
	var (
		cachedIdx   uint32
		cachedAddrs []net.IP
		hit         bool
		cname       = records.CNAME
	)
	switch qtype {
	case 1:
		if records.IPv4Hint != nil && (records.IPv4Hint.TTL == 0 || records.IPv4Hint.TTL > now) {
			cachedIdx = records.Index
			cachedAddrs = slices.Clone(records.IPv4Hint.Addresses)
			hit = true
		}
	case 28:
		if records.IPv6Hint != nil && (records.IPv6Hint.TTL == 0 || records.IPv6Hint.TTL > now) {
			cachedIdx = records.Index
			cachedAddrs = slices.Clone(records.IPv6Hint.Addresses)
			hit = true
		}
	default:
		dns.RecordMutex.RUnlock()
		return 0, nil
	}
	dns.RecordMutex.RUnlock()
	if hit {
		if cachedIdx != 0 && !dns.MatchLie(cachedIdx, name, now) {
			dns.RecordMutex.Lock()
			if records.Index != 0 && !dns.MatchLie(records.Index, name, now) {
				if ipHint&config.IPHintFakeIP != 0 {
					if idx := config.AddDNSLieWithTTL(name, outbound, dns.FakeIPTTL); idx != 0 {
						records.Index = idx
						records.ALPN = outbound.Hints.HTTP & config.HTTPHintALPN
					} else {
						records.Index = 0
					}
				} else {
					records.Index = 0
				}
			}
			cachedIdx = records.Index
			dns.RecordMutex.Unlock()
		}
		slog.Debug("dns cache hit", "name", name, "qtype", qtype, "addrs", cachedAddrs)
		return cachedIdx, cachedAddrs
	}

	var (
		response []byte
		options  dns.ServerOptions
		err      error
	)

	queryName := cmp.Or(cname, name)

	if upstream := outbound.DNS; upstream != nil && upstream.URL != nil && upstream.URL.Host != "" {
		options = upstream.Options
		request := dns.PackRequestWithOptions(queryName, qtype, 0, options)
		response, err = upstreamLookupDedup(upstream, queryName, qtype, request)
		if errors.Is(err, dns.ErrUnknownProtocol) {
			dns.RecordMutex.Lock()
			idx := config.AddDNSLieWithTTL(name, outbound, dns.FakeIPTTL)
			if idx != 0 {
				records.Index = idx
				records.ALPN = outbound.Hints.HTTP & config.HTTPHintALPN
			}
			dns.RecordMutex.Unlock()
			return idx, nil
		}
	}
	if err != nil {
		slog.Error("dns lookup failed", "name", name, "err", err)
		return 0, nil
	}

	// Clear any still-expired hint before merging the new answer so a NODATA response
	// cannot keep returning stale IPs or skip HintFallback4/HintFallback6.
	dns.RecordMutex.Lock()
	if qtype == 1 && records.IPv4Hint != nil && records.IPv4Hint.TTL != 0 && records.IPv4Hint.TTL <= now {
		records.IPv4Hint = nil
	}
	if qtype == 28 && records.IPv6Hint != nil && records.IPv6Hint.TTL != 0 && records.IPv6Hint.TTL <= now {
		records.IPv6Hint = nil
	}
	dns.RecordMutex.Unlock()

	records.GetAnswers(response, options)
	dns.RecordMutex.Lock()
	defer dns.RecordMutex.Unlock()

	if ipHint&config.IPHintFakeIP != 0 && !dns.MatchLie(records.Index, name, now) {
		if idx := config.AddDNSLieWithTTL(name, outbound, dns.FakeIPTTL); idx != 0 {
			records.Index = idx
			records.ALPN = outbound.Hints.HTTP & config.HTTPHintALPN
		} else {
			records.Index = 0
		}
	}

	var addresses []net.IP
	negExpiry := now + negativeCacheTTL
	switch qtype {
	case 1:
		if records.IPv4Hint == nil && options.Hints&dns.HintFallback4 != 0 {
			slog.Debug("dns fallback", "name", name, "fallback", options.Fallback)
			records.IPv4Hint = &dns.RecordAddresses{TTL: negExpiry, Addresses: []net.IP{options.Fallback}}
		}
		if records.IPv4Hint == nil {
			records.IPv4Hint = &dns.RecordAddresses{TTL: negExpiry, Addresses: []net.IP{}}
		}
		addresses = records.IPv4Hint.Addresses
	case 28:
		if records.IPv6Hint == nil && options.Hints&dns.HintFallback6 != 0 {
			records.IPv6Hint = &dns.RecordAddresses{TTL: negExpiry, Addresses: []net.IP{options.Fallback}}
		}
		if records.IPv6Hint == nil {
			records.IPv6Hint = &dns.RecordAddresses{TTL: negExpiry, Addresses: []net.IP{}}
		}
		addresses = records.IPv6Hint.Addresses
	default:
		return records.Index, nil
	}
	slog.Debug("nslookup", "name", name, "qtype", qtype, "addrs", addresses)
	if len(addresses) == 0 {
		return records.Index, []net.IP{}
	}
	return records.Index, slices.Clone(addresses)
}

func addressHintPtr(records *dns.Records, qtype int) **dns.RecordAddresses {
	if qtype == 28 {
		return &records.IPv6Hint
	}
	return &records.IPv4Hint
}

// cachedAddress applies the same expiry rules to A and AAAA records, atomically
// refreshing valid FakeIP slots under liesLock to prevent expiry/recycling TOCTOU.
func cachedAddress(records *dns.Records, name string, qtype int, now int64, refreshTTL uint32) (uint32, bool) {
	dns.RecordMutex.RLock()
	hint := *addressHintPtr(records, qtype)
	if hint == nil {
		idx := records.Index
		valid := idx != 0 && dns.MatchAndRefreshLie(idx, name, now, refreshTTL)
		dns.RecordMutex.RUnlock()
		if valid {
			return idx, true
		}
		if idx != 0 {
			dns.RecordMutex.Lock()
			if records.Index != 0 && !dns.MatchLie(records.Index, name, now) {
				records.Index = 0
			}
			dns.RecordMutex.Unlock()
		}
		return 0, false
	}
	if hint.TTL == 0 || hint.TTL > now {
		idx := records.Index
		staleLie := idx != 0 && !dns.MatchAndRefreshLie(idx, name, now, refreshTTL)
		dns.RecordMutex.RUnlock()
		if !staleLie {
			return idx, true
		}
		dns.RecordMutex.Lock()
		if records.Index != 0 && !dns.MatchLie(records.Index, name, now) {
			records.Index = 0
		}
		dns.RecordMutex.Unlock()
		return 0, false
	}
	dns.RecordMutex.RUnlock()

	dns.RecordMutex.Lock()
	defer dns.RecordMutex.Unlock()
	hintPtr := addressHintPtr(records, qtype)
	if *hintPtr == nil {
		if records.Index != 0 && !dns.MatchAndRefreshLie(records.Index, name, now, refreshTTL) {
			records.Index = 0
		}
		return records.Index, records.Index > 0
	}
	if ttl := (*hintPtr).TTL; ttl != 0 && ttl <= now {
		*hintPtr = nil
		if records.Index != 0 && !dns.MatchLie(records.Index, name, now) {
			records.Index = 0
		}
		return 0, false
	}
	if records.Index != 0 && !dns.MatchAndRefreshLie(records.Index, name, now, refreshTTL) {
		records.Index = 0
		return 0, false
	}
	return records.Index, true
}

// NSRequest handles a wire DNS query against config.DefaultProfile and DNS cache.
func NSRequest(request []byte, cache bool) (uint32, []byte) {
	name, qtype, end := dns.GetQName(request)
	if name == "" {
		slog.Warn("DNS malformed query")
		return 0, dns.BuildServfail(request)
	}
	binary.BigEndian.PutUint16(request[10:12], 0)
	request = request[:end]

	var (
		outbound     *config.Outbound
		routeChecked bool
		records      *dns.Records
	)
	if cache {
		records = dns.LoadCache(name)
		if records == nil {
			records = new(dns.Records)
			var offset int
			outbound, offset = config.DefaultProfile.GetOutbound(name)
			routeChecked = true // nil is also a valid rule result.
			if offset > 0 {
				if top := dns.LoadCache(name[offset:]); top != nil {
					dns.RecordMutex.RLock()
					*records = *top
					dns.RecordMutex.RUnlock()
				}
			}
			dns.StoreCache(name, records)
		}
	} else {
		records = new(dns.Records)
	}

	currentTime := time.Now().Unix()
	isUnknownType := false

	switch qtype {
	case 1, 28:
		if idx, ok := cachedAddress(records, name, qtype, currentTime, 60); ok {
			return idx, records.BuildResponse(request, qtype, 60)
		}
	case 65:
		dns.RecordMutex.RLock()
		hasALPN := records.ALPN&config.HTTPHintALPN != 0
		idx := records.Index
		staleLie := idx != 0 && !dns.MatchAndRefreshLie(idx, name, currentTime, 60)
		dns.RecordMutex.RUnlock()
		if staleLie {
			dns.RecordMutex.Lock()
			if records.Index != 0 && !dns.MatchLie(records.Index, name, currentTime) {
				records.Index = 0
			}
			dns.RecordMutex.Unlock()
		} else if hasALPN {
			return idx, records.BuildResponse(request, qtype, 3600)
		}
	default:
		isUnknownType = true
	}

	if !routeChecked {
		outbound, _ = config.DefaultProfile.GetOutbound(name)
	}

	if outbound != nil {
		dns.RecordMutex.Lock()
		records.ALPN = outbound.Hints.HTTP & config.HTTPHintALPN
		dns.RecordMutex.Unlock()
		slog.Debug("dns request", "name", name, "qtype", qtype, "dns", outbound.DNS, "protocol", outbound.Protocol)
	} else {
		slog.Debug("dns request no answer", "name", name, "qtype", qtype)
		return 0, records.BuildResponse(request, qtype, 3600)
	}

	if outbound.Hints.IP&config.IPHintFakeIP != 0 {
		dns.RecordMutex.Lock()
		if isUnknownType {
			idx := records.Index
			dns.RecordMutex.Unlock()
			return idx, records.BuildResponse(request, qtype, 3600)
		}
		if !dns.MatchAndRefreshLie(records.Index, name, currentTime, dns.FakeIPTTL) {
			records.Index = config.AddDNSLieWithTTL(name, outbound, dns.FakeIPTTL)
		}
		idx := records.Index
		dns.RecordMutex.Unlock()
		if idx == 0 {
			return 0, dns.BuildServfail(request)
		}
		return idx, records.BuildResponse(request, qtype, dns.FakeIPTTL)
	}

	upstream := outbound.DNS
	if upstream == nil || upstream.URL == nil {
		return 0, dns.BuildNxdomain(request, 86400)
	}

	options := upstream.Options
	queryReq := request
	queryType := uint16(qtype)
	if options.Hints&dns.HintIPv4 != 0 && qtype == 28 {
		dns.RecordMutex.RLock()
		idx := records.Index
		dns.RecordMutex.RUnlock()
		return idx, records.BuildResponse(request, qtype, 60)
	}
	if options.Hints&dns.HintIPv6 != 0 && qtype == 1 {
		dns.RecordMutex.RLock()
		idx := records.Index
		dns.RecordMutex.RUnlock()
		return idx, records.BuildResponse(request, qtype, 60)
	}

	dns.RecordMutex.RLock()
	cname := records.CNAME
	dns.RecordMutex.RUnlock()
	queryName := cmp.Or(cname, name)
	if options.Hints&dns.HintRepack != 0 || queryType != uint16(qtype) || cname != "" {
		id := binary.BigEndian.Uint16(request[:2])
		queryReq = dns.PackRequestWithOptions(queryName, queryType, id, options)
	}

	var (
		response []byte
		err      error
	)
	if queryType == 1 || queryType == 28 {
		response, err = upstreamLookupDedup(upstream, queryName, queryType, queryReq)
	} else {
		response, err = upstream.Lookup(queryReq, dnsDialers)
	}
	if err != nil {
		if errors.Is(err, dns.ErrUnknownProtocol) {
			slog.Error("unknown dns protocol", "scheme", upstream.URL.Scheme)
		} else {
			slog.Error("dns upstream lookup failed", "name", name, "err", err)
		}
		return 0, dns.BuildServfail(request)
	}

	var respIdx uint32
	negExpiry := currentTime + negativeCacheTTL
	switch queryType {
	case 1:
		records.GetAnswers(response, options)
		dns.RecordMutex.Lock()
		if records.IPv4Hint == nil && options.Hints&dns.HintFallback4 != 0 {
			slog.Debug("dns fallback", "name", name, "qtype", qtype, "fallback", options.Fallback)
			records.IPv4Hint = &dns.RecordAddresses{TTL: negExpiry, Addresses: []net.IP{options.Fallback}}
		}
		if records.IPv4Hint == nil {
			slog.Debug("dns no answer", "name", name, "qtype", qtype)
			records.IPv4Hint = &dns.RecordAddresses{TTL: negExpiry, Addresses: []net.IP{}}
			dns.RecordMutex.Unlock()
			return 0, records.BuildResponse(request, qtype, 0)
		}
		addrs := records.IPv4Hint.Addresses
		respIdx = records.Index
		dns.RecordMutex.Unlock()
		slog.Debug("dns response", "name", name, "qtype", qtype, "addrs", addrs)
	case 28:
		records.GetAnswers(response, options)
		dns.RecordMutex.Lock()
		if records.IPv6Hint == nil && options.Hints&dns.HintFallback6 != 0 {
			slog.Debug("dns fallback", "name", name, "qtype", qtype, "fallback", options.Fallback)
			records.IPv6Hint = &dns.RecordAddresses{TTL: negExpiry, Addresses: []net.IP{options.Fallback}}
		}
		if records.IPv6Hint == nil {
			slog.Debug("dns no answer", "name", name, "qtype", qtype)
			records.IPv6Hint = &dns.RecordAddresses{TTL: negExpiry, Addresses: []net.IP{}}
			dns.RecordMutex.Unlock()
			return 0, records.BuildResponse(request, qtype, 0)
		}
		addrs := records.IPv6Hint.Addresses
		respIdx = records.Index
		dns.RecordMutex.Unlock()
		slog.Debug("dns response", "name", name, "qtype", qtype, "addrs", addrs)
	default:
		return 0, response
	}

	return respIdx, records.BuildResponse(request, qtype, 0)
}

// ResolveTCPAddr resolves host to a single TCPAddr using outbound's DNS settings.
func ResolveTCPAddr(outbound *config.Outbound, host string, port int) (*net.TCPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		return &net.TCPAddr{IP: ip, Port: port}, nil
	}

	_, addrs := NSLookup(outbound, host, 0)
	if len(addrs) == 0 {
		return nil, errors.New("no such host")
	}

	return &net.TCPAddr{IP: addrs[rand.IntN(len(addrs))], Port: port}, nil
}

// ResolveTCPAddrs resolves host to all available TCPAddrs using outbound's DNS settings.
func ResolveTCPAddrs(outbound *config.Outbound, host string, port int) ([]*net.TCPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []*net.TCPAddr{{IP: ip, Port: port}}, nil
	}

	_, addrs := NSLookup(outbound, host, 0)
	if len(addrs) == 0 {
		return nil, errors.New("no such host")
	}
	tcpAddrs := make([]*net.TCPAddr, len(addrs))
	for i, addr := range addrs {
		tcpAddrs[i] = &net.TCPAddr{IP: addr, Port: port}
	}

	return tcpAddrs, nil
}

// GetRemoteAddresses resolves the target TCP endpoints for outbound according to its protocol.
func GetRemoteAddresses(outbound *config.Outbound, host string, port int) ([]*net.TCPAddr, error) {
	switch outbound.Protocol {
	case config.ProtocolDirect, config.Protocol6in4, config.Protocol6to4, config.ProtocolConnectIP, config.ProtocolWireGuard:
		return ResolveTCPAddrs(outbound, host, port)
	case config.ProtocolRedirect:
		if outbound.Address != "" {
			var portStr string
			var err error
			host, portStr, err = net.SplitHostPort(outbound.Address)
			if err != nil {
				return nil, err
			}
			port, err = strconv.Atoi(portStr)
			if err != nil {
				return nil, err
			}
		}
		return ResolveTCPAddrs(outbound, host, port)
	case config.ProtocolNAT64:
		addrs, err := ResolveTCPAddrs(outbound, host, port)
		if err != nil {
			return nil, err
		}
		tcpAddrs := make([]*net.TCPAddr, len(addrs))
		for i, addr := range addrs {
			proxyAddr := outbound.Address + addr.IP.String()
			tcpAddrs[i] = &net.TCPAddr{IP: net.ParseIP(proxyAddr), Port: port}
		}
		return tcpAddrs, nil
	default:
		var (
			proxyHost string
			proxyPort int
			err       error
		)
		if outbound.Protocol == config.ProtocolHTTP && strings.Contains(outbound.Address, "://") {
			sanitized := strings.ReplaceAll(strings.ReplaceAll(outbound.Address, "{target_host}", "target-host"), "{target_port}", "443")
			u, uerr := url.Parse(sanitized)
			if uerr != nil || u.Hostname() == "" {
				return nil, fmt.Errorf("invalid http proxy address %q", outbound.Address)
			}
			proxyHost = u.Hostname()
			if ps := u.Port(); ps != "" {
				proxyPort, err = strconv.Atoi(ps)
				if err != nil {
					return nil, err
				}
			} else if strings.EqualFold(u.Scheme, "https") {
				proxyPort = 443
			} else {
				proxyPort = 80
			}
		} else {
			var portStr string
			proxyHost, portStr, err = net.SplitHostPort(outbound.Address)
			if err != nil {
				return nil, err
			}
			proxyPort, err = strconv.Atoi(portStr)
			if err != nil {
				return nil, err
			}
		}
		var ob *config.Outbound
		if config.DefaultProfile != nil {
			ob, _ = config.DefaultProfile.GetOutbound(proxyHost)
		}
		if (ob == nil || ob == config.DefaultOutbound) && outbound.UsesTunnel() {
			for cur := outbound; cur != nil; cur = cur.DeviceOutbound {
				if cur.DNS != nil {
					ob = cur
					break
				}
			}
			if ob == nil || ob == config.DefaultOutbound {
				ob = outbound.TunnelBase()
			}
		} else if ob == nil {
			ob = config.DefaultOutbound
		}
		return ResolveTCPAddrs(ob, proxyHost, proxyPort)
	}
}
