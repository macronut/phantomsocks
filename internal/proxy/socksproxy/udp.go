package socksproxy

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
	"github.com/macronut/phantomsocks/internal/socks5"
)

type udpSessionKey struct {
	src  netip.AddrPort
	host string
	port int
}

func makeUDPSessionKey(srcAddr *net.UDPAddr, host string, port int) udpSessionKey {
	ap := srcAddr.AddrPort()
	if ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return udpSessionKey{src: ap, host: host, port: port}
}

type udpSession struct {
	proxy.UDPSession
	// header echoed back to the client, empty for the socks4 format
	header []byte
}

type udpPending struct {
	quic.Pending
	srcAddr  net.UDPAddr
	header   []byte
	host     string
	port     int
	outbound *config.Outbound
}

func udpRunSession(local *net.UDPConn, srcAddr net.UDPAddr, key udpSessionKey, session udpSession, connLock *sync.Mutex, connMap map[udpSessionKey]udpSession) {
	hdrLen := len(session.header)
	data := make([]byte, quic.UDPPacketSize+256)
	copy(data, session.header)

	session.Conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
	for {
		n, err := session.Conn.Read(data[hdrLen:])
		if err != nil {
			connLock.Lock()
			delete(connMap, key)
			connLock.Unlock()
			session.Conn.Close()
			return
		}
		session.Conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		reply := session.RewriteServer(data[hdrLen : hdrLen+n])
		copy(data[hdrLen:], reply)
		local.WriteToUDP(data[:hdrLen+len(reply)], &srcAddr)
	}
}

func udpStartSession(local *net.UDPConn, srcAddr net.UDPAddr, key udpSessionKey, header []byte, host string, port int, outbound *config.Outbound, initialDatagrams [][]byte, connLock *sync.Mutex, connMap map[udpSessionKey]udpSession) {
	if len(initialDatagrams) == 0 {
		return
	}

	connLock.Lock()
	if _, ok := connMap[key]; ok {
		connLock.Unlock()
		return
	}
	connLock.Unlock()

	remoteConn, err := proxy.DialUDP(outbound, host, port)
	if err != nil {
		slog.Error("SocksU dial failed", "host", host, "port", port, "err", err)
		return
	}

	session := udpSession{
		UDPSession: proxy.NewUDPSession(remoteConn, outbound),
		header:     bytes.Clone(header),
	}
	if err = session.WriteZeroPadding(); err != nil {
		slog.Error("SocksU zero write failed", "host", host, "port", port, "err", err)
		remoteConn.Close()
		return
	}

	connLock.Lock()
	connMap[key] = session
	connLock.Unlock()

	go udpRunSession(local, srcAddr, key, session, connLock, connMap)

	if err = session.FlushInitial(initialDatagrams); err != nil {
		slog.Error("SocksU flush initial failed", "host", host, "port", port, "err", err)
		connLock.Lock()
		delete(connMap, key)
		connLock.Unlock()
		remoteConn.Close()
		return
	}

	slog.Info("SocksU", "src", srcAddr, "host", host, "port", port, "outbound", outbound, "initials", len(initialDatagrams))
}

func udpContinuePending(local *net.UDPConn, key udpSessionKey, pending *udpPending, payload []byte, now time.Time, connLock *sync.Mutex, connMap map[udpSessionKey]udpSession, pendingMap map[udpSessionKey]*udpPending) {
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

	if !quic.IsInitialDatagram(payload) {
		datagrams := pending.Datagrams()
		datagrams = append(datagrams, bytes.Clone(payload))
		connLock.Lock()
		delete(pendingMap, key)
		connLock.Unlock()
		udpStartSession(local, pending.srcAddr, key, pending.header, pending.host, pending.port, pending.outbound, datagrams, connLock, connMap)
		return
	}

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
	udpStartSession(local, pending.srcAddr, key, pending.header, pending.host, pending.port, pending.outbound, datagrams, connLock, connMap)
}

func getUDPTarget(ip net.IP, host string) (string, *config.Outbound) {
	var outbound *config.Outbound

	if host == "" && ip != nil {
		if index, ok := dns.ParseFakeIPIndex(ip); ok {
			name, ob, valid := config.GetDNSLie(index)
			if !valid {
				slog.Warn("fake IP index out of range", "index", index, "ip", ip)
				return "", nil
			}
			host, outbound = name, ob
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
	connMap := make(map[udpSessionKey]udpSession)
	pendingMap := make(map[udpSessionKey]*udpPending)
	dnsSem := make(chan struct{}, socksDNSConcurrency)
	data := make([]byte, quic.UDPPacketSize+256)

	for {
		n, srcAddr, err := local.ReadFromUDP(data)
		if err != nil {
			slog.Error("SocksU read failed", "err", err)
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
			header = bytes.Clone(data[:hdrLen])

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

		host, outbound := getUDPTarget(addr, host)
		if outbound == nil {
			continue
		}

		key := makeUDPSessionKey(srcAddr, host, port)
		payload := bytes.Clone(data[hdrLen:n])

		if port == 53 && len(header) != 0 {
			select {
			case dnsSem <- struct{}{}:
				dnsAddr := &net.UDPAddr{
					IP:   append(net.IP(nil), srcAddr.IP...),
					Port: srcAddr.Port,
					Zone: srcAddr.Zone,
				}
				go func() {
					defer func() { <-dnsSem }()
					interceptDNSUDP(local, dnsAddr, header, payload)
				}()
			default:
				slog.Warn("Socks(DNS) busy", "src", srcAddr)
			}
			continue
		}

		connLock.Lock()
		if session, ok := connMap[key]; ok {
			connLock.Unlock()
			if writeErr := session.WriteUpstream(payload); writeErr != nil {
				slog.Error("SocksU upstream write failed", "err", writeErr)
			}
			continue
		}

		now := time.Now()
		if pending, ok := pendingMap[key]; ok {
			connLock.Unlock()
			udpContinuePending(local, key, pending, payload, now, &connLock, connMap, pendingMap)
			continue
		}
		connLock.Unlock()

		if outbound.Hints.UDP&config.UDPHintAllow == 0 {
			continue
		}

		if outbound.Hints.QUIC&config.QUICHintFrag != 0 && quic.IsInitialDatagram(payload) {
			connLock.Lock()
			if len(connMap)+len(pendingMap) >= quic.PendingLimit {
				connLock.Unlock()
				slog.Warn("SocksU pending session limit", "src", srcAddr)
				continue
			}
			pending := &udpPending{
				srcAddr:  *srcAddr,
				header:   bytes.Clone(header),
				host:     host,
				port:     port,
				outbound: outbound,
			}
			pendingMap[key] = pending
			connLock.Unlock()
			udpContinuePending(local, key, pending, payload, now, &connLock, connMap, pendingMap)
			continue
		}

		udpStartSession(local, *srcAddr, key, header, host, port, outbound, [][]byte{payload}, &connLock, connMap)
	}
}
