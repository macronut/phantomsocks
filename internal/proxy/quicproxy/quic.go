package quicproxy

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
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

// Serve listens for inbound QUIC UDP packets and routes them by SNI.
func Serve(address string) {
	client, err := netutil.ListenUDP(address)
	if err != nil {
		slog.Error("QUIC listen failed", "address", address, "err", err)
		return
	}
	defer client.Close()

	table := netutil.NewAsyncUDPTable[netip.AddrPort](
		quicMaxSessions,
		quicMaxDialWorker,
		quicMaxQueued,
		quicIdleTimeout,
	)
	pendingMap := make(map[netip.AddrPort]*quic.Pending)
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

		if found, writeErr := table.WriteExisting(clientAddr, data[:n]); found {
			if writeErr != nil {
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

		addr, host, ob, initDgrams := clientAddr, sni, outbound, datagrams
		var us proxy.UDPSession
		err = table.Start(
			addr,
			nil,
			func() (net.Conn, error) {
				conn, dialErr := proxy.DialUDPWithDeadline(ob, host, 443, time.Now().Add(quicSetupTimeout))
				if dialErr != nil {
					slog.Error("QUIC dial failed", "sni", host, "err", dialErr)
				}
				return conn, dialErr
			},
			func(remoteConn net.Conn) (func([]byte) error, error) {
				us = proxy.NewUDPSession(remoteConn, ob)
				if err := us.WriteZeroPadding(); err != nil {
					slog.Error("QUIC zero write failed", "sni", host, "err", err)
					return nil, err
				}
				if err := us.FlushInitial(initDgrams); err != nil {
					slog.Error("QUIC flush initial failed", "sni", host, "err", err)
					return nil, err
				}
				return us.WriteUpstream, nil
			},
			func(sess *netutil.AsyncUDPSession, remoteConn net.Conn) {
				bufPtr := netutil.GetUDPBuf()
				defer netutil.PutUDPBuf(bufPtr)
				buf := (*bufPtr)[:quic.UDPPacketSize]

				_ = sess.Deadline.ForceRead(remoteConn)
				for {
					rn, rerr := remoteConn.Read(buf)
					if rerr != nil {
						return
					}
					_ = sess.Deadline.RefreshRead(remoteConn)
					reply := us.RewriteServer(buf[:rn])
					client.WriteToUDPAddrPort(reply, addr)
				}
			},
		)
		if errors.Is(err, netutil.ErrUDPSessionLimit) {
			slog.Warn("QUIC session limit", "client", addr)
		} else if errors.Is(err, netutil.ErrUDPDialLimit) {
			slog.Warn("QUIC dial concurrency limit", "client", addr, "sni", host)
		} else if err == nil {
			slog.Info("QUIC", "client", addr, "sni", host)
		}
	}
}
