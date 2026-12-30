package socksproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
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

type udpPending struct {
	quic.Pending
	srcAddr  netip.AddrPort
	header   []byte
	host     string
	port     int
	outbound *config.Outbound
}

func udpStartSessionAsync(local *net.UDPConn, srcAddr netip.AddrPort, key udpSessionKey, header []byte, host string, port int, outbound *config.Outbound, initialDatagrams [][]byte, table *netutil.AsyncUDPTable[udpSessionKey]) {
	if len(initialDatagrams) == 0 {
		return
	}
	hdr := bytes.Clone(header)
	var us proxy.UDPSession
	err := table.Start(
		key,
		nil,
		func() (net.Conn, error) {
			conn, dialErr := proxy.DialUDPWithDeadline(outbound, host, port, time.Now().Add(socksUDPSetupTimeout))
			if dialErr != nil {
				slog.Error("SocksU dial failed", "host", host, "port", port, "err", dialErr)
			}
			return conn, dialErr
		},
		func(remoteConn net.Conn) (func([]byte) error, error) {
			us = proxy.NewUDPSession(remoteConn, outbound)
			if err := us.WriteZeroPadding(); err != nil {
				slog.Error("SocksU zero write failed", "host", host, "port", port, "err", err)
				return nil, err
			}
			if err := us.FlushInitial(initialDatagrams); err != nil {
				slog.Error("SocksU flush initial failed", "host", host, "port", port, "err", err)
				return nil, err
			}
			return us.WriteUpstream, nil
		},
		func(sess *netutil.AsyncUDPSession, remoteConn net.Conn) {
			slog.Info("SocksU", "src", srcAddr, "host", host, "port", port, "outbound", outbound, "initials", len(initialDatagrams))
			hdrLen := len(hdr)
			bufPtr := netutil.GetUDPBuf()
			defer netutil.PutUDPBuf(bufPtr)
			data := *bufPtr
			copy(data, hdr)

			_ = sess.Deadline.ForceRead(remoteConn)
			for {
				n, rerr := remoteConn.Read(data[hdrLen : hdrLen+quic.UDPPacketSize])
				if rerr != nil {
					return
				}
				_ = sess.Deadline.RefreshRead(remoteConn)
				reply := us.RewriteServer(data[hdrLen : hdrLen+n])
				if hdrLen+len(reply) <= len(data) {
					if len(reply) > 0 && &reply[0] != &data[hdrLen] {
						copy(data[hdrLen:], reply)
					}
					_, _ = local.WriteToUDPAddrPort(data[:hdrLen+len(reply)], srcAddr)
				} else {
					out := make([]byte, hdrLen+len(reply))
					copy(out, hdr)
					copy(out[hdrLen:], reply)
					_, _ = local.WriteToUDPAddrPort(out, srcAddr)
				}
			}
		},
	)
	if errors.Is(err, netutil.ErrUDPSessionLimit) {
		slog.Warn("SocksU session limit", "src", srcAddr)
	} else if errors.Is(err, netutil.ErrUDPDialLimit) {
		slog.Warn("SocksU dial concurrency limit", "src", srcAddr, "host", host)
	}
}

func udpContinuePending(local *net.UDPConn, key udpSessionKey, pending *udpPending, payload []byte, now time.Time, table *netutil.AsyncUDPTable[udpSessionKey], pendingMap map[udpSessionKey]*udpPending) {
	if pendingMap[key] != pending {
		return
	}
	if pending.Expired(now) {
		delete(pendingMap, key)
		slog.Debug("SocksU Initial timeout", "src", pending.srcAddr, "host", pending.host, "port", pending.port)
		return
	}

	datagrams, waiting, err := pending.Accumulate(payload, now)
	if err != nil {
		delete(pendingMap, key)
		slog.Debug("SocksU Initial collect failed", "err", err)
		return
	}
	if waiting {
		packetCount, contiguous := pending.Stats()
		slog.Debug("SocksU waiting ClientHello", "src", pending.srcAddr, "host", pending.host, "port", pending.port,
			"packets", packetCount, "contiguous", contiguous)
		return
	}

	delete(pendingMap, key)
	udpStartSessionAsync(local, pending.srcAddr, key, pending.header, pending.host, pending.port, pending.outbound, datagrams, table)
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

	table := netutil.NewAsyncUDPTable[udpSessionKey](
		socksUDPMaxSessions,
		socksUDPMaxDialWorker,
		socksUDPMaxQueued,
		socksUDPIdleTimeout,
	)
	pendingMap := make(map[udpSessionKey]*udpPending)
	dnsSem := make(chan struct{}, socksDNSConcurrency)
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

		if found, writeErr := table.WriteExisting(key, payload); found {
			if writeErr != nil {
				slog.Error("SocksU upstream write failed", "err", writeErr)
			}
			continue
		}

		now := time.Now()
		if pending, ok := pendingMap[key]; ok {
			udpContinuePending(local, key, pending, payload, now, table, pendingMap)
			continue
		}

		targetHost, outbound := getUDPTarget(addr, host)
		if outbound == nil || outbound.Hints.UDP&config.UDPHintAllow == 0 {
			continue
		}

		if outbound.Hints.QUIC&config.QUICHintFrag != 0 && quic.IsInitialDatagram(payload) {
			if len(pendingMap) >= quic.PendingLimit || table.Len()+len(pendingMap) >= socksUDPMaxSessions {
				sweepExpiredUDPPending(pendingMap, now)
			}
			if len(pendingMap) >= quic.PendingLimit || table.Len()+len(pendingMap) >= socksUDPMaxSessions {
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
			udpContinuePending(local, key, pending, payload, now, table, pendingMap)
			continue
		}

		udpStartSessionAsync(local, srcAddr, key, header, targetHost, port, outbound, [][]byte{bytes.Clone(payload)}, table)
	}
}
