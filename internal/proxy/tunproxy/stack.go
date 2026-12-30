//go:build tunnel || wireguard || masque

package tunproxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/proxy/dnsproxy"
	"github.com/macronut/phantomsocks/internal/quic"
	"github.com/macronut/phantomsocks/internal/resolver"
)

const (
	tunNICID tcpip.NICID = 1

	// OpenWrt-oriented TCP buffer bounds keep per-connection RAM predictable on
	// memory-constrained routers while allowing full link saturation.
	tcpForwarderRecvBuf     = 64 * 1024
	tcpForwarderMaxInFlight = 1024
	tcpBufMin               = 4 * 1024
	tcpBufDefault           = 64 * 1024
	tcpBufMax               = 512 * 1024

	tcpKeepAliveIdle     = 60 * time.Second
	tcpKeepAliveInterval = 15 * time.Second
	tcpKeepAliveCount    = 4

	defaultUDPIdleTimeout    = 2 * time.Minute
	defaultUDPSetupTimeout   = 15 * time.Second
	defaultDNSUDPIdleTimeout = 5 * time.Second
	defaultUDPMaxSessions    = 1024
	defaultUDPMaxDialWorkers = 64

	dnsPort = 53
	// dnsUDPPacketSize covers standard EDNS0 UDP DNS payloads.
	dnsUDPPacketSize = 4096
)

// Stack bridges a gVisor LinkEndpoint (backed by a TUN device or test channel)
// to phantomsocks TCP and UDP outbound forwarding.
type Stack struct {
	s       *stack.Stack
	cfg     StackConfig
	dialSem chan struct{}

	closeOnce sync.Once
	closed    chan struct{}

	mu          sync.Mutex
	closing     bool
	conns       map[io.Closer]struct{}
	udpSessions int

	wg sync.WaitGroup
}

// Attach builds a forwarding stack for a caller-owned packet link.
func (cfg StackConfig) Attach(ep stack.LinkEndpoint) (io.Closer, error) {
	return NewStack(ep, cfg)
}

// NewStack initializes a dual-stack (IPv4 + IPv6) gVisor netstack in
// promiscuous/spoofing mode attached to ep.
func NewStack(ep stack.LinkEndpoint, cfg StackConfig) (*Stack, error) {
	if ep == nil {
		return nil, errors.New("TUN link endpoint is nil")
	}
	if cfg.TCPHandler == nil {
		cfg.TCPHandler = func(conn net.Conn, dst *net.TCPAddr) {
			proxy.TCPRedirect(conn, dst, "", nil)
		}
	}
	if cfg.UDPTargetResolver == nil {
		cfg.UDPTargetResolver = defaultUDPTarget
	}
	if cfg.UDPDialer == nil {
		cfg.UDPDialer = proxy.DialUDPWithDeadline
	}
	if cfg.DNSAddr.IsValid() {
		cfg.DNSAddr = cfg.DNSAddr.Unmap()
		if cfg.DNSUDPHandler == nil {
			cfg.DNSUDPHandler = func(req []byte) []byte {
				_, resp := resolver.NSRequest(req, true)
				return resp
			}
		}
		if cfg.DNSTCPHandler == nil {
			cfg.DNSTCPHandler = dnsproxy.ServeTCP
		}
	}
	if cfg.UDPIdleTimeout <= 0 {
		cfg.UDPIdleTimeout = defaultUDPIdleTimeout
	}
	if cfg.UDPSetupTimeout <= 0 {
		cfg.UDPSetupTimeout = defaultUDPSetupTimeout
	}
	if cfg.UDPMaxSessions <= 0 {
		cfg.UDPMaxSessions = defaultUDPMaxSessions
	}
	if cfg.UDPMaxDialWorkers <= 0 {
		cfg.UDPMaxDialWorkers = defaultUDPMaxDialWorkers
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	if err := configureStackOptions(s, cfg.TCPBufMax); err != nil {
		ep.Close()
		s.Close()
		s.Wait()
		return nil, err
	}

	ts := &Stack{
		s:       s,
		cfg:     cfg,
		dialSem: make(chan struct{}, cfg.UDPMaxDialWorkers),
		closed:  make(chan struct{}),
		conns:   make(map[io.Closer]struct{}),
	}

	tcpFwd := tcp.NewForwarder(s, tcpForwarderRecvBuf, tcpForwarderMaxInFlight, ts.handleTCPForward)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, ts.handleUDPForward)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	if err := s.CreateNIC(tunNICID, ep); err != nil {
		ep.Close()
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("create gVisor NIC: %v", err)
	}
	if err := s.SetPromiscuousMode(tunNICID, true); err != nil {
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("enable promiscuous mode: %v", err)
	}
	if err := s.SetSpoofing(tunNICID, true); err != nil {
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("enable spoofing mode: %v", err)
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: tunNICID},
		{Destination: header.IPv6EmptySubnet, NIC: tunNICID},
	})

	return ts, nil
}

func configureStackOptions(s *stack.Stack, maxBuf int) error {
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fmt.Errorf("enable TCP SACK: %v", err)
	}

	modBuf := tcpip.TCPModerateReceiveBufferOption(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &modBuf); err != nil {
		return fmt.Errorf("enable TCP receive buffer moderation: %v", err)
	}

	if maxBuf <= 0 {
		maxBuf = tcpBufMax
	}
	defBuf := min(tcpBufDefault, maxBuf)
	minBuf := min(tcpBufMin, defBuf)

	rcvRange := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     minBuf,
		Default: defBuf,
		Max:     maxBuf,
	}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvRange); err != nil {
		return fmt.Errorf("set TCP receive buffer range: %v", err)
	}

	sndRange := tcpip.TCPSendBufferSizeRangeOption{
		Min:     minBuf,
		Default: defBuf,
		Max:     maxBuf,
	}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndRange); err != nil {
		return fmt.Errorf("set TCP send buffer range: %v", err)
	}
	return nil
}

// Close shuts down the gVisor stack, waits for link dispatchers to exit, and
// tears down tracked active connections.
func (ts *Stack) Close() error {
	ts.closeOnce.Do(func() {
		ts.mu.Lock()
		ts.closing = true
		close(ts.closed)
		toClose := slices.Collect(maps.Keys(ts.conns))
		ts.mu.Unlock()

		for _, c := range toClose {
			_ = c.Close()
		}

		ts.s.Close()
		ts.s.Wait()
	})
	return nil
}

func (ts *Stack) trackConn(c io.Closer) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.closing {
		return false
	}
	ts.conns[c] = struct{}{}
	return true
}

func (ts *Stack) untrackConn(c io.Closer) {
	ts.mu.Lock()
	delete(ts.conns, c)
	ts.mu.Unlock()
}

func (ts *Stack) handleTCPForward(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP := id.Local.Addr().Unmap()
	srcIP := id.Remote.Addr().Unmap()
	if !dstIP.IsValid() || dstIP == srcIP {
		r.Complete(true)
		return
	}

	ts.mu.Lock()
	closing := ts.closing
	ts.mu.Unlock()
	if closing {
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		slog.Debug("TUN(TCP) create endpoint failed", "src", srcIP, "dst", dstIP, "port", id.Local.Port(), "err", err)
		return
	}
	r.Complete(false)

	ep.SocketOptions().SetKeepAlive(true)
	idle := tcpip.KeepaliveIdleOption(tcpKeepAliveIdle)
	_ = ep.SetSockOpt(&idle)
	interval := tcpip.KeepaliveIntervalOption(tcpKeepAliveInterval)
	_ = ep.SetSockOpt(&interval)
	_ = ep.SetSockOptInt(tcpip.KeepaliveCountOption, tcpKeepAliveCount)

	conn := gonet.NewTCPConn(&wq, ep)
	if !ts.trackConn(conn) {
		_ = conn.Close()
		return
	}

	if ts.isVirtualDNS(dstIP, id.Local.Port()) {
		ts.wg.Go(func() {
			defer ts.untrackConn(conn)
			defer conn.Close()
			ts.cfg.DNSTCPHandler(conn)
		})
		return
	}

	dstAddr := &net.TCPAddr{
		IP:   net.IP(dstIP.AsSlice()),
		Port: int(id.Local.Port()),
	}

	ts.wg.Go(func() {
		defer ts.untrackConn(conn)
		defer conn.Close()
		ts.cfg.TCPHandler(conn, dstAddr)
	})
}

func (ts *Stack) isVirtualDNS(dstIP netip.Addr, dstPort uint16) bool {
	return dstPort == dnsPort && ts.cfg.DNSAddr.IsValid() && dstIP == ts.cfg.DNSAddr
}

func (ts *Stack) handleUDPForward(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dstIP := id.Local.Addr().Unmap()
	srcIP := id.Remote.Addr().Unmap()
	if !dstIP.IsValid() || dstIP == srcIP {
		return false
	}

	ts.mu.Lock()
	if ts.closing || ts.udpSessions >= ts.cfg.UDPMaxSessions {
		ts.mu.Unlock()
		if !ts.closing {
			slog.Warn("TUN(UDP) session limit reached", "limit", ts.cfg.UDPMaxSessions)
		}
		return false
	}
	ts.udpSessions++
	ts.mu.Unlock()

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		ts.mu.Lock()
		ts.udpSessions--
		ts.mu.Unlock()
		slog.Debug("TUN(UDP) create endpoint failed", "src", srcIP, "dst", dstIP, "port", id.Local.Port(), "err", err)
		return false
	}

	localConn := gonet.NewUDPConn(&wq, ep)
	if !ts.trackConn(localConn) {
		ts.mu.Lock()
		ts.udpSessions--
		ts.mu.Unlock()
		_ = localConn.Close()
		return false
	}

	if ts.isVirtualDNS(dstIP, id.Local.Port()) {
		ts.wg.Go(func() { ts.runDNSUDPSession(localConn) })
		return true
	}

	srcAddr := &net.UDPAddr{
		IP:   net.IP(srcIP.AsSlice()),
		Port: int(id.Remote.Port()),
	}
	dstAddr := &net.UDPAddr{
		IP:   net.IP(dstIP.AsSlice()),
		Port: int(id.Local.Port()),
	}

	ts.wg.Go(func() { ts.runUDPSession(localConn, srcAddr, dstAddr) })
	return true
}

func (ts *Stack) runDNSUDPSession(localConn *gonet.UDPConn) {
	defer ts.releaseUDPSession(localConn)
	defer localConn.Close()

	idleTimeout := min(defaultDNSUDPIdleTimeout, ts.cfg.UDPIdleTimeout)
	buf := make([]byte, dnsUDPPacketSize)
	for {
		_ = localConn.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err := localConn.Read(buf)
		if err != nil || n == 0 {
			return
		}
		resp := ts.cfg.DNSUDPHandler(bytes.Clone(buf[:n]))
		if len(resp) == 0 {
			continue
		}
		if _, err := localConn.Write(resp); err != nil {
			return
		}
	}
}

func (ts *Stack) releaseUDPSession(localConn io.Closer) {
	ts.mu.Lock()
	delete(ts.conns, localConn)
	ts.udpSessions--
	ts.mu.Unlock()
}

func (ts *Stack) readInitialUDPSession(localConn *gonet.UDPConn, srcAddr, dstAddr *net.UDPAddr) (host string, outbound *config.Outbound, initialDatagrams [][]byte, ok bool) {
	bufPtr := netutil.GetUDPBuf()
	defer netutil.PutUDPBuf(bufPtr)
	buf := (*bufPtr)[:quic.UDPPacketSize]

	_ = localConn.SetReadDeadline(time.Now().Add(ts.cfg.UDPSetupTimeout))
	n, err := localConn.Read(buf)
	if err != nil || n == 0 {
		return "", nil, nil, false
	}
	firstPacket := bytes.Clone(buf[:n])

	host, outbound = ts.cfg.UDPTargetResolver(dstAddr)
	if outbound == nil {
		slog.Debug("TUN(UDP) no outbound", "src", srcAddr, "dst", dstAddr)
		return "", nil, nil, false
	}
	if !udpAllowed(outbound, firstPacket) {
		slog.Debug("TUN(UDP) not allowed", "src", srcAddr, "host", host)
		return "", nil, nil, false
	}

	if outbound.Hints.QUIC&config.QUICHintFrag != 0 && quic.IsInitialDatagram(firstPacket) {
		initialDatagrams, host, outbound = ts.collectQUICInitial(localConn, dstAddr, firstPacket, buf)
		if len(initialDatagrams) == 0 || outbound == nil {
			return "", nil, nil, false
		}
		return host, outbound, initialDatagrams, true
	}
	return host, outbound, [][]byte{firstPacket}, true
}

func (ts *Stack) runUDPSession(localConn *gonet.UDPConn, srcAddr, dstAddr *net.UDPAddr) {
	defer ts.releaseUDPSession(localConn)
	defer localConn.Close()

	host, outbound, initialDatagrams, ok := ts.readInitialUDPSession(localConn, srcAddr, dstAddr)
	if !ok {
		return
	}

	timer := time.NewTimer(ts.cfg.UDPSetupTimeout)
	select {
	case ts.dialSem <- struct{}{}:
		timer.Stop()
	case <-timer.C:
		slog.Warn("TUN(UDP) setup timeout", "src", srcAddr, "dst", dstAddr)
		return
	case <-ts.closed:
		timer.Stop()
		return
	}

	deadline := time.Now().Add(ts.cfg.UDPSetupTimeout)
	remoteConn, err := ts.cfg.UDPDialer(outbound, host, dstAddr.Port, deadline)
	<-ts.dialSem
	if err != nil {
		slog.Error("TUN(UDP) dial remote failed", "host", host, "port", dstAddr.Port, "err", err)
		return
	}
	if !ts.trackConn(remoteConn) {
		_ = remoteConn.Close()
		return
	}
	defer ts.untrackConn(remoteConn)
	defer remoteConn.Close()

	slog.Info("TUN(UDP)", "src", srcAddr, "host", host, "port", dstAddr.Port, "outbound", outbound, "initials", len(initialDatagrams))

	session := proxy.NewUDPSession(remoteConn, outbound)
	if err := session.WriteZeroPadding(); err != nil {
		slog.Error("TUN(UDP) zero write failed", "err", err)
		return
	}
	if err := session.FlushInitial(initialDatagrams); err != nil {
		slog.Error("TUN(UDP) flush initial failed", "err", err)
		return
	}

	localDL := netutil.NewDeadlineThrottler(ts.cfg.UDPIdleTimeout)
	remoteDL := netutil.NewDeadlineThrottler(ts.cfg.UDPIdleTimeout)
	_ = localDL.ForceRead(localConn)
	_ = remoteDL.ForceRead(remoteConn)

	replyDone := make(chan struct{})
	go func() {
		defer close(replyDone)
		replyBufPtr := netutil.GetUDPBuf()
		defer netutil.PutUDPBuf(replyBufPtr)
		replyBuf := (*replyBufPtr)[:quic.UDPPacketSize]
		for {
			rn, rerr := remoteConn.Read(replyBuf)
			if rerr != nil {
				_ = localConn.Close()
				return
			}
			_ = remoteDL.RefreshRead(remoteConn)
			reply := session.RewriteServer(replyBuf[:rn])
			if _, werr := localConn.Write(reply); werr != nil {
				_ = remoteConn.Close()
				return
			}
			_ = localDL.RefreshRead(localConn)
		}
	}()

	bufPtr := netutil.GetUDPBuf()
	defer netutil.PutUDPBuf(bufPtr)
	buf := (*bufPtr)[:quic.UDPPacketSize]
	for {
		rn, rerr := localConn.Read(buf)
		if rerr != nil {
			_ = remoteConn.Close()
			break
		}
		_ = localDL.RefreshRead(localConn)
		if werr := session.WriteUpstream(buf[:rn]); werr != nil {
			slog.Debug("TUN(UDP) write upstream failed", "err", werr)
			_ = remoteConn.Close()
			break
		}
		_ = remoteDL.RefreshRead(remoteConn)
	}

	_ = localConn.Close()
	<-replyDone
}

func (ts *Stack) collectQUICInitial(
	localConn *gonet.UDPConn,
	dstAddr *net.UDPAddr,
	firstPacket []byte,
	buf []byte,
) ([][]byte, string, *config.Outbound) {
	var pending quic.Pending
	data := firstPacket
	for {
		now := time.Now()
		if pending.Expired(now) {
			slog.Debug("TUN(UDP) Initial timeout", "dst", dstAddr)
			return nil, "", nil
		}
		sni, err := pending.Add(data, now)
		if err != nil {
			slog.Debug("TUN(UDP) Initial collect failed", "err", err)
			return nil, "", nil
		}
		if pending.OverLimit() {
			slog.Warn("TUN(UDP) Initial pending limit", "dst", dstAddr)
			return nil, "", nil
		}
		if sni != "" {
			host, outbound := ts.cfg.UDPTargetResolver(dstAddr)
			return pending.Datagrams(), host, outbound
		}

		_ = localConn.SetReadDeadline(now.Add(ts.cfg.UDPSetupTimeout))
		n, err := localConn.Read(buf)
		if err != nil || n == 0 {
			return nil, "", nil
		}
		data = buf[:n]
	}
}

func udpAllowed(outbound *config.Outbound, data []byte) bool {
	if outbound == nil {
		return false
	}
	if outbound.Hints.UDP&config.UDPHintUDP != 0 {
		return true
	}
	return outbound.Hints.UDP&config.UDPHintQUIC != 0 && quic.IsInitialDatagram(data)
}

func defaultUDPTarget(dstAddr *net.UDPAddr) (string, *config.Outbound) {
	ip := dstAddr.IP
	if index, ok := dns.ParseFakeIPIndex(ip); ok {
		name, outbound, valid := config.GetDNSLie(index)
		if !valid {
			return "", nil
		}
		return name, outbound
	}

	host := ip.String()
	if config.DefaultProfile == nil {
		return host, nil
	}
	return host, config.DefaultProfile.GetOutboundByIP(ip)
}
