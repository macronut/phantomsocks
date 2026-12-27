package socksproxy

import (
	"bytes"
	"encoding/binary"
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
	"github.com/macronut/phantomsocks/internal/socks5"
)

const (
	socksUDPIdleTimeout   = 2 * time.Minute
	socksUDPSetupTimeout  = 15 * time.Second
	socksUDPMaxSessions   = 4096
	socksUDPMaxDialWorker = 64
	socksUDPMaxQueued     = 32
)

type udpSessionKey struct {
	src     netip.AddrPort
	dstAddr netip.Addr
	host    string
	port    int
}

func makeUDPSessionKey(ap netip.AddrPort, host string, port int) udpSessionKey {
	if ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return udpSessionKey{src: ap, host: host, port: port}
}

func makeRawUDPSessionKey(ap netip.AddrPort, ip net.IP, host string, port int) udpSessionKey {
	if ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	if len(ip) > 0 && host == "" {
		if dst, ok := netip.AddrFromSlice(ip); ok {
			return udpSessionKey{src: ap, dstAddr: dst.Unmap(), port: port}
		}
	}
	return udpSessionKey{src: ap, host: host, port: port}
}

type udpSession struct {
	proxy.UDPSession
	// header echoed back to the client, empty for the socks4 format
	header   []byte
	deadline *netutil.DeadlineThrottler

	mu      sync.Mutex
	ready   bool
	closed  bool
	pending [][]byte
}

func (s *udpSession) enqueueOrWrite(payload []byte) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if !s.ready {
		if len(s.pending) < socksUDPMaxQueued {
			s.pending = append(s.pending, bytes.Clone(payload))
		}
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	if err := s.WriteUpstream(payload); err != nil {
		return err
	}
	if s.deadline != nil {
		_ = s.deadline.RefreshRead(s.Conn)
	}
	return nil
}

type udpPending struct {
	quic.Pending
	srcAddr  netip.AddrPort
	header   []byte
	host     string
	port     int
	outbound *config.Outbound
}

func udpRunSession(local *net.UDPConn, srcAddr netip.AddrPort, key udpSessionKey, session *udpSession, connLock *sync.Mutex, connMap map[udpSessionKey]*udpSession) {
	hdrLen := len(session.header)
	bufPtr := netutil.GetUDPBuf()
	defer netutil.PutUDPBuf(bufPtr)
	data := *bufPtr
	copy(data, session.header)

	_ = session.deadline.ForceRead(session.Conn)
	for {
		n, err := session.Conn.Read(data[hdrLen : hdrLen+quic.UDPPacketSize])
		if err != nil {
			session.mu.Lock()
			session.closed = true
			session.mu.Unlock()
			connLock.Lock()
			if cur, ok := connMap[key]; ok && cur == session {
				delete(connMap, key)
			}
			connLock.Unlock()
			session.Conn.Close()
			return
		}
		_ = session.deadline.RefreshRead(session.Conn)
		reply := session.RewriteServer(data[hdrLen : hdrLen+n])
		if hdrLen+len(reply) <= len(data) {
			if len(reply) > 0 && &reply[0] != &data[hdrLen] {
				copy(data[hdrLen:], reply)
			}
			_, _ = local.WriteToUDPAddrPort(data[:hdrLen+len(reply)], srcAddr)
		} else {
			out := make([]byte, hdrLen+len(reply))
			copy(out, session.header)
			copy(out[hdrLen:], reply)
			_, _ = local.WriteToUDPAddrPort(out, srcAddr)
		}
	}
}

func udpStartSessionAsync(local *net.UDPConn, srcAddr netip.AddrPort, key udpSessionKey, header []byte, host string, port int, outbound *config.Outbound, initialDatagrams [][]byte, connLock *sync.Mutex, connMap map[udpSessionKey]*udpSession, dialSem chan struct{}) {
	if len(initialDatagrams) == 0 {
		return
	}

	dl := netutil.NewDeadlineThrottler(socksUDPIdleTimeout)
	session := &udpSession{
		header:   bytes.Clone(header),
		deadline: &dl,
	}

	connLock.Lock()
	if _, ok := connMap[key]; ok {
		connLock.Unlock()
		return
	}
	if len(connMap) >= socksUDPMaxSessions {
		connLock.Unlock()
		slog.Warn("SocksU session limit", "src", srcAddr)
		return
	}
	connMap[key] = session
	connLock.Unlock()

	select {
	case dialSem <- struct{}{}:
	default:
		connLock.Lock()
		if cur, ok := connMap[key]; ok && cur == session {
			delete(connMap, key)
		}
		connLock.Unlock()
		slog.Warn("SocksU dial concurrency limit", "src", srcAddr, "host", host)
		return
	}

	go func() {
		cleanup := func() {
			session.mu.Lock()
			session.closed = true
			session.pending = nil
			session.mu.Unlock()
			connLock.Lock()
			if cur, ok := connMap[key]; ok && cur == session {
				delete(connMap, key)
			}
			connLock.Unlock()
		}

		remoteConn, err := proxy.DialUDPWithDeadline(outbound, host, port, time.Now().Add(socksUDPSetupTimeout))
		<-dialSem
		if err != nil {
			slog.Error("SocksU dial failed", "host", host, "port", port, "err", err)
			cleanup()
			return
		}

		session.UDPSession = proxy.NewUDPSession(remoteConn, outbound)
		if err = session.WriteZeroPadding(); err != nil {
			slog.Error("SocksU zero write failed", "host", host, "port", port, "err", err)
			remoteConn.Close()
			cleanup()
			return
		}

		if err = session.FlushInitial(initialDatagrams); err != nil {
			slog.Error("SocksU flush initial failed", "host", host, "port", port, "err", err)
			remoteConn.Close()
			cleanup()
			return
		}

		for {
			session.mu.Lock()
			if len(session.pending) == 0 {
				session.ready = true
				session.mu.Unlock()
				break
			}
			queued := session.pending
			session.pending = nil
			session.mu.Unlock()
			for _, pkt := range queued {
				if err = session.WriteUpstream(pkt); err != nil {
					slog.Error("SocksU flush queued failed", "host", host, "port", port, "err", err)
					remoteConn.Close()
					cleanup()
					return
				}
			}
		}

		slog.Info("SocksU", "src", srcAddr, "host", host, "port", port, "outbound", outbound, "initials", len(initialDatagrams))
		udpRunSession(local, srcAddr, key, session, connLock, connMap)
	}()
}

func udpContinuePending(local *net.UDPConn, key udpSessionKey, pending *udpPending, payload []byte, now time.Time, connLock *sync.Mutex, connMap map[udpSessionKey]*udpSession, pendingMap map[udpSessionKey]*udpPending, dialSem chan struct{}) {
	connLock.Lock()
	if pendingMap[key] != pending {
		connLock.Unlock()
		return
	}
	if pending.Expired(now) {
		delete(pendingMap, key)
		connLock.Unlock()
		slog.Debug("SocksU Initial timeout", "src", pending.srcAddr, "host", pending.host, "port", pending.port)
		return
	}
	connLock.Unlock()

	datagrams, waiting, err := pending.Accumulate(payload, now)
	if err != nil {
		connLock.Lock()
		delete(pendingMap, key)
		connLock.Unlock()
		slog.Debug("SocksU Initial collect failed", "err", err)
		return
	}
	if waiting {
		packetCount, contiguous := pending.Stats()
		slog.Debug("SocksU waiting ClientHello", "src", pending.srcAddr, "host", pending.host, "port", pending.port,
			"packets", packetCount, "contiguous", contiguous)
		return
	}

	connLock.Lock()
	delete(pendingMap, key)
	connLock.Unlock()
	udpStartSessionAsync(local, pending.srcAddr, key, pending.header, pending.host, pending.port, pending.outbound, datagrams, connLock, connMap, dialSem)
}

func sweepExpiredUDPPending(pendingMap map[udpSessionKey]*udpPending, now time.Time) {
	for k, p := range pendingMap {
		if p.Expired(now) {
			delete(pendingMap, k)
		}
	}
}

func getUDPTarget(ip net.IP, host string) (string, *config.Outbound) {
	var outbound *config.Outbound

	if host == "" && ip != nil {
		if index, ok := dns.ParseFakeIPIndex(ip); ok {
			name, lieOutbound, valid := config.GetDNSLie(index)
			if !valid {
				slog.Warn("fake IP index out of range", "index", index, "ip", ip)
				return "", nil
			}
			host, outbound = name, lieOutbound
		}
	}

	if outbound == nil {
		if host != "" {
			outbound, _ = config.DefaultProfile.GetOutbound(host)
		} else if ip != nil {
			outbound = config.DefaultProfile.GetOutboundByIP(ip)
		}
	}

	if host == "" {
		if ip == nil {
			return "", nil
		}
		host = ip.String()
	}

	return host, outbound
}

// ServeUDP relays SOCKS4/SOCKS5 UDP ASSOCIATE datagrams on address.
func ServeUDP(address string) {
	laddr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		slog.Error("SocksU resolve listen address failed", "address", address, "err", err)
		return
	}
	local, err := net.ListenUDP("udp", laddr)
	if err != nil {
		slog.Error("SocksU listen failed", "address", address, "err", err)
		return
	}
	defer local.Close()

	var connLock sync.Mutex
	connMap := make(map[udpSessionKey]*udpSession)
	pendingMap := make(map[udpSessionKey]*udpPending)
	dnsSem := make(chan struct{}, socksDNSConcurrency)
	dialSem := make(chan struct{}, socksUDPMaxDialWorker)
	data := make([]byte, quic.UDPPacketSize+256)

	for {
		n, srcAddr, err := local.ReadFromUDPAddrPort(data)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Error("SocksU read failed", "err", err)
			time.Sleep(5 * time.Millisecond)
			continue
		}

		var (
			host   string
			addr   net.IP
			port   int
			hdrLen int
			header []byte
		)

		if n > 8 && data[0] == 4 {
			if data[1] != 1 {
				continue
			}
			port = int(binary.BigEndian.Uint16(data[2:4]))
			addr = net.IP(data[4:8])
			hdrLen = 8
		} else {
			hdrLen = socks5.UDPHeaderLen(data[:n])
			if hdrLen == 0 || data[2] != 0 || n <= hdrLen {
				continue
			}
			header = data[:hdrLen:hdrLen]

			switch data[3] {
			case 0x01: // IPv4
				addr = net.IP(data[4:8])
				port = int(binary.BigEndian.Uint16(data[8:10]))
			case 0x03: // Domain
				addrLen := int(data[4])
				host = string(data[5 : 5+addrLen])
				port = int(binary.BigEndian.Uint16(data[5+addrLen:]))
			case 0x04: // IPv6
				addr = net.IP(data[4:20])
				port = int(binary.BigEndian.Uint16(data[20:22]))
			}
		}

		if port == 53 && len(header) != 0 {
			select {
			case dnsSem <- struct{}{}:
				packet := bytes.Clone(data[:n])
				go func() {
					defer func() { <-dnsSem }()
					interceptDNSUDP(local, srcAddr, packet[:hdrLen:hdrLen], packet[hdrLen:])
				}()
			default:
				slog.Warn("Socks(DNS) busy", "src", srcAddr)
			}
			continue
		}

		key := makeRawUDPSessionKey(srcAddr, addr, host, port)
		payload := data[hdrLen:n:n]

		connLock.Lock()
		if session, ok := connMap[key]; ok {
			connLock.Unlock()
			if writeErr := session.enqueueOrWrite(payload); writeErr != nil {
				slog.Error("SocksU upstream write failed", "err", writeErr)
			}
			continue
		}

		now := time.Now()
		if pending, ok := pendingMap[key]; ok {
			connLock.Unlock()
			udpContinuePending(local, key, pending, payload, now, &connLock, connMap, pendingMap, dialSem)
			continue
		}
		connLock.Unlock()

		targetHost, outbound := getUDPTarget(addr, host)
		if outbound == nil || outbound.Hints.UDP&config.UDPHintAllow == 0 {
			continue
		}

		if outbound.Hints.QUIC&config.QUICHintFrag != 0 && quic.IsInitialDatagram(payload) {
			connLock.Lock()
			if len(pendingMap) >= quic.PendingLimit || len(connMap)+len(pendingMap) >= socksUDPMaxSessions {
				sweepExpiredUDPPending(pendingMap, now)
			}
			if len(pendingMap) >= quic.PendingLimit || len(connMap)+len(pendingMap) >= socksUDPMaxSessions {
				connLock.Unlock()
				slog.Warn("SocksU pending session limit", "src", srcAddr)
				continue
			}
			pending := &udpPending{
				srcAddr:  srcAddr,
				header:   bytes.Clone(header),
				host:     targetHost,
				port:     port,
				outbound: outbound,
			}
			pendingMap[key] = pending
			connLock.Unlock()
			udpContinuePending(local, key, pending, payload, now, &connLock, connMap, pendingMap, dialSem)
			continue
		}

		udpStartSessionAsync(local, srcAddr, key, header, targetHost, port, outbound, [][]byte{bytes.Clone(payload)}, &connLock, connMap, dialSem)
	}
}
