package quicproxy

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/quic"
)

const (
	quicIdleTimeout   = 2 * time.Minute
	quicSetupTimeout  = 15 * time.Second
	quicMaxSessions   = 4096
	quicMaxDialWorker = 64
	quicMaxQueued     = 32
)

type quicSession struct {
	proxy.UDPSession
	deadline *netutil.DeadlineThrottler

	mu      sync.Mutex
	ready   bool
	closed  bool
	pending [][]byte
}

func (s *quicSession) enqueueOrWrite(data []byte) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if !s.ready {
		if len(s.pending) < quicMaxQueued {
			s.pending = append(s.pending, bytes.Clone(data))
		}
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	if err := s.WriteUpstream(data); err != nil {
		return err
	}
	if s.deadline != nil {
		_ = s.deadline.RefreshRead(s.Conn)
	}
	return nil
}

func runSession(client *net.UDPConn, clientAddr netip.AddrPort, s *quicSession, connLock *sync.RWMutex, connMap map[netip.AddrPort]*quicSession) {
	bufPtr := netutil.GetUDPBuf()
	defer netutil.PutUDPBuf(bufPtr)
	buf := (*bufPtr)[:quic.UDPPacketSize]

	_ = s.deadline.ForceRead(s.Conn)
	for {
		n, err := s.Conn.Read(buf)
		if err != nil {
			s.mu.Lock()
			s.closed = true
			s.mu.Unlock()
			connLock.Lock()
			if cur, ok := connMap[clientAddr]; ok && cur == s {
				delete(connMap, clientAddr)
			}
			connLock.Unlock()
			s.Conn.Close()
			return
		}
		_ = s.deadline.RefreshRead(s.Conn)
		reply := s.RewriteServer(buf[:n])
		client.WriteToUDPAddrPort(reply, clientAddr)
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

	var connLock sync.RWMutex
	connMap := make(map[netip.AddrPort]*quicSession)
	pendingMap := make(map[netip.AddrPort]*quic.Pending)
	dialSem := make(chan struct{}, quicMaxDialWorker)
	data := make([]byte, quic.UDPPacketSize)

	for {
		n, clientAddr, err := client.ReadFromUDPAddrPort(data)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Error("QUIC read failed", "err", err)
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if clientAddr.Addr().Is4In6() {
			clientAddr = netip.AddrPortFrom(clientAddr.Addr().Unmap(), clientAddr.Port())
		}

		connLock.RLock()
		s, ok := connMap[clientAddr]
		connLock.RUnlock()

		if ok {
			if writeErr := s.enqueueOrWrite(data[:n]); writeErr != nil {
				slog.Error("QUIC upstream write failed", "client", clientAddr, "err", writeErr)
			}
			continue
		}

		now := time.Now()
		pending := pendingMap[clientAddr]
		if pending == nil || pending.Expired(now) {
			if len(pendingMap) >= quic.PendingLimit {
				for key, candidate := range pendingMap {
					if candidate.Expired(now) {
						delete(pendingMap, key)
					}
				}
			}
			if len(pendingMap) >= quic.PendingLimit {
				slog.Warn("QUIC pending session limit", "client", clientAddr)
				continue
			}
			pending = &quic.Pending{}
			pendingMap[clientAddr] = pending
		}
		sni, collectErr := pending.Add(data[:n], now)
		if collectErr != nil {
			delete(pendingMap, clientAddr)
			slog.Debug("QUIC Initial collect failed", "client", clientAddr, "err", collectErr)
			continue
		}
		if pending.OverLimit() {
			delete(pendingMap, clientAddr)
			slog.Warn("QUIC Initial pending limit", "client", clientAddr)
			continue
		}
		if sni == "" {
			packetCount, contiguous := pending.Stats()
			slog.Debug("QUIC waiting ClientHello", "client", clientAddr, "packets", packetCount, "contiguous", contiguous)
			continue
		}
		datagrams := pending.Datagrams()
		delete(pendingMap, clientAddr)

		if config.DefaultProfile == nil {
			continue
		}
		outbound, _ := config.DefaultProfile.GetOutbound(sni)
		if outbound == nil || outbound.Hints.UDP&config.UDPHintAllow == 0 {
			continue
		}

		dl := netutil.NewDeadlineThrottler(quicIdleTimeout)
		sess := &quicSession{deadline: &dl}
		connLock.Lock()
		if len(connMap) >= quicMaxSessions {
			connLock.Unlock()
			slog.Warn("QUIC session limit", "client", clientAddr)
			continue
		}
		connMap[clientAddr] = sess
		connLock.Unlock()

		select {
		case dialSem <- struct{}{}:
		default:
			connLock.Lock()
			if cur, ok := connMap[clientAddr]; ok && cur == sess {
				delete(connMap, clientAddr)
			}
			connLock.Unlock()
			slog.Warn("QUIC dial concurrency limit", "client", clientAddr, "sni", sni)
			continue
		}

		slog.Info("QUIC", "client", clientAddr, "sni", sni)
		go func(addr netip.AddrPort, host string, outbound *config.Outbound, initDgrams [][]byte, sess *quicSession) {
			cleanup := func() {
				sess.mu.Lock()
				sess.closed = true
				sess.pending = nil
				sess.mu.Unlock()
				connLock.Lock()
				if cur, ok := connMap[addr]; ok && cur == sess {
					delete(connMap, addr)
				}
				connLock.Unlock()
			}

			remoteConn, dialErr := proxy.DialUDPWithDeadline(outbound, host, 443, time.Now().Add(quicSetupTimeout))
			<-dialSem
			if dialErr != nil {
				slog.Error("QUIC dial failed", "sni", host, "err", dialErr)
				cleanup()
				return
			}

			sess.UDPSession = proxy.NewUDPSession(remoteConn, outbound)
			if err := sess.WriteZeroPadding(); err != nil {
				slog.Error("QUIC zero write failed", "sni", host, "err", err)
				remoteConn.Close()
				cleanup()
				return
			}
			if err := sess.FlushInitial(initDgrams); err != nil {
				slog.Error("QUIC flush initial failed", "sni", host, "err", err)
				remoteConn.Close()
				cleanup()
				return
			}

			for {
				sess.mu.Lock()
				if len(sess.pending) == 0 {
					sess.ready = true
					sess.mu.Unlock()
					break
				}
				queued := sess.pending
				sess.pending = nil
				sess.mu.Unlock()
				for _, pkt := range queued {
					if err := sess.WriteUpstream(pkt); err != nil {
						slog.Error("QUIC flush queued failed", "sni", host, "err", err)
						remoteConn.Close()
						cleanup()
						return
					}
				}
			}

			runSession(client, addr, sess, &connLock, connMap)
		}(clientAddr, sni, outbound, datagrams, sess)
	}
}
