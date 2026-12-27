package tproxy

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/quic"
)

const (
	udpIdleTimeout    = 2 * time.Minute
	udpSetupTimeout   = 15 * time.Second
	udpMaxSessions    = 1024
	udpMaxPending     = 32
	udpMaxPendingSize = 256 * 1024
	udpMaxDialWorkers = 64
)

type udpSession struct {
	proxy.UDPSession
	key        udpSessionKey
	srcAddr    netip.AddrPort
	dstAddr    netip.AddrPort
	upstream   chan []byte
	relayError chan error
	done       chan struct{}
	deadline   netutil.DeadlineThrottler

	mu         sync.Mutex
	closed     bool
	queuedSize int
	localConn  *net.UDPConn
}

type udpSessionManager struct {
	mu       sync.RWMutex
	sessions map[udpSessionKey]*udpSession
	pending  map[udpSessionKey]*pendingSession
	dialSem  chan struct{}
}

type pendingSession struct {
	mu      sync.Mutex
	srcAddr netip.AddrPort
	dstAddr netip.AddrPort
	quic.Pending
}

type udpSessionKey struct {
	src netip.AddrPort
	dst netip.AddrPort
}

func normalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	if ap.Addr().Is4In6() {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return ap
}

func (manager *udpSessionManager) sweepExpiredPendingLocked(now time.Time) {
	for k, p := range manager.pending {
		p.mu.Lock()
		expired := p.Expired(now)
		p.mu.Unlock()
		if expired {
			delete(manager.pending, k)
		}
	}
}

func (manager *udpSessionManager) dispatch(srcAddr, dstAddr netip.AddrPort, data []byte) {
	srcAddr = normalizeAddrPort(srcAddr)
	dstAddr = normalizeAddrPort(dstAddr)
	key := udpSessionKey{src: srcAddr, dst: dstAddr}

	manager.mu.RLock()
	if session, ok := manager.sessions[key]; ok {
		manager.mu.RUnlock()
		if !session.enqueue(data) {
			slog.Warn("TProxy(UDP) queue full", "src", srcAddr, "dst", dstAddr)
		}
		return
	}
	pending, hasPending := manager.pending[key]
	manager.mu.RUnlock()

	now := time.Now()
	if hasPending {
		manager.continuePending(key, pending, data, now)
		return
	}

	host, outbound := getUDPTarget(dstAddr.Addr())
	if outbound == nil {
		slog.Debug("TProxy(UDP) no outbound", "src", srcAddr, "dst", dstAddr)
		return
	}
	if !udpAllowed(outbound, data) {
		slog.Debug("TProxy(UDP) not allowed", "src", srcAddr, "host", host)
		return
	}

	manager.mu.Lock()
	if session, ok := manager.sessions[key]; ok {
		manager.mu.Unlock()
		if !session.enqueue(data) {
			slog.Warn("TProxy(UDP) queue full", "src", srcAddr, "dst", dstAddr)
		}
		return
	}
	if existing, ok := manager.pending[key]; ok {
		manager.mu.Unlock()
		manager.continuePending(key, existing, data, now)
		return
	}
	if len(manager.sessions)+len(manager.pending) >= udpMaxSessions {
		manager.sweepExpiredPendingLocked(now)
	}
	if len(manager.sessions)+len(manager.pending) >= udpMaxSessions {
		manager.mu.Unlock()
		slog.Warn("TProxy(UDP) session limit")
		return
	}

	if outbound.Hints.QUIC&config.QUICHintFrag != 0 && quic.IsInitialDatagram(data) {
		p := &pendingSession{
			srcAddr: srcAddr,
			dstAddr: dstAddr,
		}
		manager.pending[key] = p
		manager.mu.Unlock()
		manager.continuePending(key, p, data, now)
		return
	}

	datagrams := [][]byte{bytes.Clone(data)}
	session := manager.startSessionLocked(key, srcAddr, dstAddr, host, outbound, datagrams)
	manager.mu.Unlock()
	if session != nil {
		slog.Info("TProxy(UDP)", "src", srcAddr, "host", host, "port", dstAddr.Port(), "outbound", outbound, "initials", len(datagrams))
		go manager.run(session, host, datagrams)
	}
}

func (manager *udpSessionManager) continuePending(
	key udpSessionKey,
	pending *pendingSession,
	data []byte,
	now time.Time,
) {
	pending.mu.Lock()
	if pending.Expired(now) {
		pending.mu.Unlock()
		manager.mu.Lock()
		if manager.pending[key] == pending {
			delete(manager.pending, key)
		}
		manager.mu.Unlock()
		slog.Debug("TProxy(UDP) Initial timeout", "src", pending.srcAddr, "dst", pending.dstAddr)
		return
	}

	sni, err := pending.Add(data, now)
	if err != nil {
		pending.mu.Unlock()
		manager.mu.Lock()
		if manager.pending[key] == pending {
			delete(manager.pending, key)
		}
		manager.mu.Unlock()
		slog.Debug("TProxy(UDP) Initial collect failed", "err", err)
		return
	}
	if pending.OverLimit() {
		pending.mu.Unlock()
		manager.mu.Lock()
		if manager.pending[key] == pending {
			delete(manager.pending, key)
		}
		manager.mu.Unlock()
		slog.Warn("TProxy(UDP) Initial pending limit", "src", pending.srcAddr)
		return
	}
	if sni == "" {
		n, contiguous := pending.Stats()
		pending.mu.Unlock()
		slog.Debug("TProxy(UDP) waiting ClientHello", "src", pending.srcAddr, "packets", n, "contiguous", contiguous)
		return
	}

	datagrams := pending.Datagrams()
	srcAddr := pending.srcAddr
	dstAddr := pending.dstAddr
	pending.mu.Unlock()

	host, outbound := getUDPTarget(dstAddr.Addr())

	manager.mu.Lock()
	if manager.pending[key] != pending {
		manager.mu.Unlock()
		return
	}
	delete(manager.pending, key)
	if outbound == nil {
		manager.mu.Unlock()
		slog.Debug("TProxy(UDP) no outbound", "src", srcAddr, "dst", dstAddr)
		return
	}
	session := manager.startSessionLocked(key, srcAddr, dstAddr, host, outbound, datagrams)
	manager.mu.Unlock()
	if session != nil {
		slog.Info("TProxy(UDP)", "src", srcAddr, "host", host, "port", dstAddr.Port(), "outbound", outbound, "initials", len(datagrams))
		go manager.run(session, host, datagrams)
	}
}

func (manager *udpSessionManager) startSessionLocked(
	key udpSessionKey,
	srcAddr, dstAddr netip.AddrPort,
	host string,
	outbound *config.Outbound,
	initialDatagrams [][]byte,
) *udpSession {
	if len(initialDatagrams) == 0 {
		return nil
	}
	if _, ok := manager.sessions[key]; ok {
		return nil
	}
	if len(manager.sessions) >= udpMaxSessions {
		slog.Warn("TProxy(UDP) session limit")
		return nil
	}

	session := &udpSession{
		UDPSession: proxy.NewUDPSession(nil, outbound),
		key:        key,
		srcAddr:    srcAddr,
		dstAddr:    dstAddr,
		upstream:   make(chan []byte, udpMaxPending),
		relayError: make(chan error, 1),
		done:       make(chan struct{}),
		deadline:   netutil.NewDeadlineThrottler(udpIdleTimeout),
	}
	manager.sessions[key] = session
	return session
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

func (session *udpSession) enqueue(data []byte) bool {
	packet := bytes.Clone(data)

	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed {
		return false
	}
	if session.queuedSize+len(packet) > udpMaxPendingSize {
		return false
	}
	select {
	case session.upstream <- packet:
		session.queuedSize += len(packet)
		return true
	default:
		return false
	}
}

func (manager *udpSessionManager) remove(session *udpSession) {
	session.mu.Lock()
	if session.closed {
		session.mu.Unlock()
		return
	}
	session.closed = true
	close(session.done)
	session.mu.Unlock()

	manager.mu.Lock()
	if manager.sessions[session.key] == session {
		delete(manager.sessions, session.key)
	}
	manager.mu.Unlock()

	if session.Conn != nil {
		session.Conn.Close()
	}
	if session.localConn != nil {
		session.localConn.Close()
	}
}

func (session *udpSession) flushUpstream() error {
	for {
		select {
		case packet := <-session.upstream:
			session.mu.Lock()
			session.queuedSize -= len(packet)
			session.mu.Unlock()
			if err := session.WriteUpstream(packet); err != nil {
				return err
			}
			if err := session.refreshDeadline(); err != nil {
				return err
			}
		default:
			return nil
		}
	}
}

func (manager *udpSessionManager) run(session *udpSession, host string, initialDatagrams [][]byte) {
	defer manager.remove(session)

	timer := time.NewTimer(udpSetupTimeout)
	defer timer.Stop()
	select {
	case manager.dialSem <- struct{}{}:
	case <-timer.C:
		slog.Warn("TProxy(UDP) setup timeout", "src", session.srcAddr, "dst", session.dstAddr)
		return
	}

	var err error
	session.localConn, err = dialTProxyUDP(net.UDPAddrFromAddrPort(session.dstAddr))
	if err != nil {
		<-manager.dialSem
		slog.Error("TProxy(UDP) dial local failed", "err", err)
		return
	}
	deadline := time.Now().Add(udpSetupTimeout)
	session.Conn, err = proxy.DialUDPWithDeadline(session.Outbound, host, int(session.dstAddr.Port()), deadline)
	if err != nil {
		<-manager.dialSem
		slog.Error("TProxy(UDP) dial remote failed", "host", host, "err", err)
		return
	}
	<-manager.dialSem

	if err = session.WriteZeroPadding(); err != nil {
		slog.Error("TProxy(UDP) zero write failed", "err", err)
		return
	}

	if err = session.FlushInitial(initialDatagrams); err != nil {
		slog.Error("TProxy(UDP) flush initial failed", "err", err)
		return
	}
	if err = session.flushUpstream(); err != nil {
		slog.Error("TProxy(UDP) flush upstream failed", "err", err)
		return
	}
	if err = session.deadline.ForceRead(session.Conn); err != nil {
		slog.Error("TProxy(UDP) refresh deadline failed", "err", err)
		return
	}

	go session.relayReplies()

	for {
		select {
		case packet := <-session.upstream:
			session.mu.Lock()
			session.queuedSize -= len(packet)
			session.mu.Unlock()
			if err = session.WriteUpstream(packet); err != nil {
				slog.Error("TProxy(UDP) write upstream failed", "err", err)
				return
			}
			if err = session.refreshDeadline(); err != nil {
				slog.Error("TProxy(UDP) refresh deadline failed", "err", err)
				return
			}
		case err = <-session.relayError:
			if err != nil {
				slog.Error("TProxy(UDP) relay failed", "err", err)
			}
			return
		}
	}
}

func (session *udpSession) refreshDeadline() error {
	return session.deadline.RefreshRead(session.Conn)
}

func (session *udpSession) relayReplies() {
	bufPtr := netutil.GetUDPBuf()
	defer netutil.PutUDPBuf(bufPtr)
	b := (*bufPtr)[:quic.UDPPacketSize]

	for {
		n, err := session.Conn.Read(b)
		if err == nil {
			reply := session.RewriteServer(b[:n])
			_, err = session.localConn.WriteToUDPAddrPort(reply, session.srcAddr)
		}
		if err != nil {
			select {
			case session.relayError <- err:
			case <-session.done:
			}
			return
		}
		if err = session.refreshDeadline(); err != nil {
			select {
			case session.relayError <- err:
			case <-session.done:
			}
			return
		}
	}
}

func getUDPTarget(addr netip.Addr) (string, *config.Outbound) {
	ip := net.IP(addr.AsSlice())
	if index, ok := dns.ParseFakeIPIndex(ip); ok {
		name, outbound, ok := config.GetDNSLie(index)
		if !ok {
			return "", nil
		}
		return name, outbound
	}

	host := addr.String()
	if config.DefaultProfile == nil {
		return host, nil
	}
	return host, config.DefaultProfile.GetOutboundByIP(ip)
}

// ServeUDP listens for transparent UDP packets via Linux TPROXY.
func ServeUDP(address string) {
	laddr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		slog.Error("TProxy(UDP) resolve listen address failed", "address", address, "err", err)
		return
	}
	network := "udp4"
	if laddr.IP != nil && laddr.IP.To4() == nil {
		network = "udp6"
	}
	client, err := listenTProxyUDP(network, laddr)
	if err != nil {
		slog.Error("TProxy(UDP) listen failed", "address", address, "err", err)
		return
	}
	defer client.Close()

	manager := &udpSessionManager{
		sessions: make(map[udpSessionKey]*udpSession),
		pending:  make(map[udpSessionKey]*pendingSession),
		dialSem:  make(chan struct{}, udpMaxDialWorkers),
	}
	b := make([]byte, quic.UDPPacketSize)
	oob := make([]byte, 1024)
	for {
		n, srcAddr, dstAddr, err := readFromTProxyUDP(client, b, oob)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Error("TProxy(UDP) read failed", "err", err)
			time.Sleep(5 * time.Millisecond)
			continue
		}
		manager.dispatch(srcAddr, dstAddr, b[:n])
	}
}
