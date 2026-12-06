package tproxy

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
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
	srcAddr    net.UDPAddr
	dstAddr    net.UDPAddr
	upstream   chan []byte
	relayError chan error
	done       chan struct{}

	mu         sync.Mutex
	closed     bool
	queuedSize int
	localConn  *net.UDPConn
}

type udpSessionManager struct {
	mu       sync.Mutex
	sessions map[udpSessionKey]*udpSession
	pending  map[udpSessionKey]*pendingSession
	dialSem  chan struct{}
}

type pendingSession struct {
	srcAddr net.UDPAddr
	dstAddr net.UDPAddr
	quic.Pending
}

type udpSessionKey struct {
	src netip.AddrPort
	dst netip.AddrPort
}

func udpAddrPort(addr *net.UDPAddr) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(addr.IP)
	ip = ip.Unmap()
	if addr.Zone != "" && ip.Is6() {
		ip = ip.WithZone(addr.Zone)
	}
	return netip.AddrPortFrom(ip, uint16(addr.Port))
}

func cloneUDPAddr(addr *net.UDPAddr) net.UDPAddr {
	return net.UDPAddr{
		IP:   append(net.IP(nil), addr.IP...),
		Port: addr.Port,
		Zone: addr.Zone,
	}
}

func (manager *udpSessionManager) dispatch(srcAddr, dstAddr *net.UDPAddr, data []byte) {
	key := udpSessionKey{src: udpAddrPort(srcAddr), dst: udpAddrPort(dstAddr)}

	manager.mu.Lock()
	if session, ok := manager.sessions[key]; ok {
		manager.mu.Unlock()
		if !session.enqueue(data) {
			slog.Warn("TProxy(UDP) queue full", "src", srcAddr, "dst", dstAddr)
		}
		return
	}

	now := time.Now()
	if pending, ok := manager.pending[key]; ok {
		manager.mu.Unlock()
		manager.continuePending(key, pending, data, now)
		return
	}
	if len(manager.sessions)+len(manager.pending) >= udpMaxSessions {
		manager.mu.Unlock()
		slog.Warn("TProxy(UDP) session limit")
		return
	}

	host, outbound := getUDPTarget(dstAddr)
	if outbound == nil {
		manager.mu.Unlock()
		slog.Debug("TProxy(UDP) no outbound", "src", srcAddr, "dst", dstAddr)
		return
	}
	if !udpAllowed(outbound, data) {
		manager.mu.Unlock()
		slog.Debug("TProxy(UDP) not allowed", "src", srcAddr, "host", host)
		return
	}

	if outbound.Hints.QUIC&config.QUICHintFrag != 0 && quic.IsInitialDatagram(data) {
		pending := &pendingSession{
			srcAddr: cloneUDPAddr(srcAddr),
			dstAddr: cloneUDPAddr(dstAddr),
		}
		manager.pending[key] = pending
		manager.mu.Unlock()
		manager.continuePending(key, pending, data, now)
		return
	}

	datagrams := [][]byte{bytes.Clone(data)}
	if !manager.startSession(key, srcAddr, dstAddr, host, outbound, datagrams) {
		manager.mu.Unlock()
		return
	}
	manager.mu.Unlock()
}

func (manager *udpSessionManager) continuePending(
	key udpSessionKey,
	pending *pendingSession,
	data []byte,
	now time.Time,
) {
	manager.mu.Lock()
	if manager.pending[key] != pending {
		manager.mu.Unlock()
		return
	}
	if pending.Expired(now) {
		delete(manager.pending, key)
		manager.mu.Unlock()
		slog.Debug("TProxy(UDP) Initial timeout", "src", pending.srcAddr, "dst", pending.dstAddr)
		return
	}

	sni, err := pending.Add(data, now)
	if err != nil {
		delete(manager.pending, key)
		manager.mu.Unlock()
		slog.Debug("TProxy(UDP) Initial collect failed", "err", err)
		return
	}
	if pending.OverLimit() {
		delete(manager.pending, key)
		manager.mu.Unlock()
		slog.Warn("TProxy(UDP) Initial pending limit", "src", pending.srcAddr)
		return
	}
	if sni == "" {
		n, contiguous := pending.Stats()
		slog.Debug("TProxy(UDP) waiting ClientHello", "src", pending.srcAddr, "packets", n, "contiguous", contiguous)
		manager.mu.Unlock()
		return
	}

	datagrams := pending.Datagrams()
	srcAddr := pending.srcAddr
	dstAddr := pending.dstAddr
	delete(manager.pending, key)

	host, outbound := getUDPTarget(&dstAddr)
	if outbound == nil {
		manager.mu.Unlock()
		slog.Debug("TProxy(UDP) no outbound", "src", srcAddr, "dst", dstAddr)
		return
	}
	if !manager.startSession(key, &srcAddr, &dstAddr, host, outbound, datagrams) {
		manager.mu.Unlock()
		return
	}
	manager.mu.Unlock()
}

func (manager *udpSessionManager) startSession(
	key udpSessionKey,
	srcAddr, dstAddr *net.UDPAddr,
	host string,
	outbound *config.Outbound,
	initialDatagrams [][]byte,
) bool {
	if len(initialDatagrams) == 0 {
		return false
	}
	if _, ok := manager.sessions[key]; ok {
		return false
	}
	if len(manager.sessions) >= udpMaxSessions {
		slog.Warn("TProxy(UDP) session limit")
		return false
	}

	session := &udpSession{
		UDPSession: proxy.NewUDPSession(nil, outbound),
		key:        key,
		srcAddr:    cloneUDPAddr(srcAddr),
		dstAddr:    cloneUDPAddr(dstAddr),
		upstream:   make(chan []byte, udpMaxPending),
		relayError: make(chan error, 1),
		done:       make(chan struct{}),
	}
	manager.sessions[key] = session
	slog.Info("TProxy(UDP)", "src", srcAddr, "host", host, "port", dstAddr.Port, "outbound", outbound, "initials", len(initialDatagrams))
	go manager.run(session, host, initialDatagrams)
	return true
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
	session.localConn, err = dialTProxyUDP(&session.dstAddr)
	if err != nil {
		<-manager.dialSem
		slog.Error("TProxy(UDP) dial local failed", "err", err)
		return
	}
	deadline := time.Now().Add(udpSetupTimeout)
	session.Conn, err = proxy.DialUDPWithDeadline(session.Outbound, host, session.dstAddr.Port, deadline)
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
	if err = session.refreshDeadline(); err != nil {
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
	return session.Conn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
}

func (session *udpSession) relayReplies() {
	b := make([]byte, quic.UDPPacketSize)
	for {
		n, err := session.Conn.Read(b)
		if err == nil {
			reply := session.RewriteServer(b[:n])
			_, err = session.localConn.WriteToUDP(reply, &session.srcAddr)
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

func getUDPTarget(dstAddr *net.UDPAddr) (string, *config.Outbound) {
	ip := dstAddr.IP
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == dns.VirtualAddrPrefix {
		index := int(binary.BigEndian.Uint16(ip4[2:4]))
		name, ob, ok := config.GetDNSLie(index)
		if !ok {
			return "", nil
		}
		return name, ob
	}

	host := ip.String()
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
	for {
		n, srcAddr, dstAddr, err := readFromTProxyUDP(client, b)
		if err != nil {
			slog.Error("TProxy(UDP) read failed", "err", err)
			continue
		}
		manager.dispatch(srcAddr, dstAddr, b[:n])
	}
}
