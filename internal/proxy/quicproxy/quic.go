package quicproxy

import (
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/quic"
)

func runSession(client *net.UDPConn, clientAddr *net.UDPAddr, clientKey string, s proxy.UDPSession, connLock *sync.Mutex, connMap map[string]proxy.UDPSession) {
	buf := make([]byte, quic.UDPPacketSize)
	s.Conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
	for {
		n, err := s.Conn.Read(buf)
		if err != nil {
			connLock.Lock()
			delete(connMap, clientKey)
			connLock.Unlock()
			s.Conn.Close()
			return
		}
		s.Conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		reply := s.RewriteServer(buf[:n])
		client.WriteToUDP(reply, clientAddr)
	}
}

// Serve listens for inbound QUIC UDP packets and routes them by SNI.
func Serve(address string) {
	client, err := netutil.ListenUDP(address)
	if err != nil {
		slog.Error("QUIC listen failed", "address", address, "err", err)
		return
	}
	defer client.Close()

	var connLock sync.Mutex
	connMap := make(map[string]proxy.UDPSession)
	pendingMap := make(map[string]*quic.Pending)
	data := make([]byte, quic.UDPPacketSize)

	for {
		n, clientAddr, err := client.ReadFromUDP(data)
		if err != nil {
			slog.Error("QUIC read failed", "err", err)
			return
		}

		clientKey := clientAddr.String()
		connLock.Lock()
		s, ok := connMap[clientKey]
		connLock.Unlock()

		if ok {
			if writeErr := s.WriteUpstream(data[:n]); writeErr != nil {
				slog.Error("QUIC upstream write failed", "client", clientKey, "err", writeErr)
			}
			continue
		}

		now := time.Now()
		connLock.Lock()
		pending := pendingMap[clientKey]
		if pending == nil || pending.Expired(now) {
			if len(pendingMap) >= quic.PendingLimit {
				for key, candidate := range pendingMap {
					if candidate.Expired(now) {
						delete(pendingMap, key)
					}
				}
			}
			if len(pendingMap) >= quic.PendingLimit {
				connLock.Unlock()
				slog.Warn("QUIC pending session limit", "client", clientKey)
				continue
			}
			pending = &quic.Pending{}
			pendingMap[clientKey] = pending
		}
		sni, collectErr := pending.Add(data[:n], now)
		if collectErr != nil {
			delete(pendingMap, clientKey)
			connLock.Unlock()
			slog.Debug("QUIC Initial collect failed", "client", clientKey, "err", collectErr)
			continue
		}
		if pending.OverLimit() {
			delete(pendingMap, clientKey)
			connLock.Unlock()
			slog.Warn("QUIC Initial pending limit", "client", clientKey)
			continue
		}
		if sni == "" {
			packetCount, contiguous := pending.Stats()
			slog.Debug("QUIC waiting ClientHello", "client", clientKey, "packets", packetCount, "contiguous", contiguous)
			connLock.Unlock()
			continue
		}
		datagrams := pending.Datagrams()
		delete(pendingMap, clientKey)
		connLock.Unlock()

		if config.DefaultProfile == nil {
			continue
		}
		outbound, _ := config.DefaultProfile.GetOutbound(sni)
		if outbound == nil || outbound.Hints.UDP&config.UDPHintAllow == 0 {
			continue
		}

		slog.Info("QUIC", "client", clientAddr, "sni", sni)

		remoteConn, err := proxy.DialUDP(outbound, sni, 443)
		if err != nil {
			slog.Error("QUIC dial failed", "sni", sni, "err", err)
			continue
		}

		s = proxy.NewUDPSession(remoteConn, outbound)
		if err = s.WriteZeroPadding(); err != nil {
			slog.Error("QUIC zero write failed", "sni", sni, "err", err)
			remoteConn.Close()
			continue
		}

		connLock.Lock()
		connMap[clientKey] = s
		connLock.Unlock()

		if err = s.FlushInitial(datagrams); err != nil {
			slog.Error("QUIC flush initial failed", "sni", sni, "err", err)
			connLock.Lock()
			delete(connMap, clientKey)
			connLock.Unlock()
			remoteConn.Close()
			continue
		}

		go runSession(client, clientAddr, clientKey, s, &connLock, connMap)
	}
}
