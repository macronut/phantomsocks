package portmap

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/macronut/phantomsocks/internal/netutil"
)

const (
	portmapUDPIdleTimeout   = 2 * time.Minute
	portmapUDPMaxSessions   = 4096
	portmapUDPMaxDialWorker = 64
	portmapUDPMaxQueued     = 32
)

type portmapUDPSession struct {
	conn     net.Conn
	deadline *netutil.DeadlineThrottler

	mu      sync.Mutex
	ready   bool
	closed  bool
	pending [][]byte
}

func (s *portmapUDPSession) enqueueOrWrite(data []byte) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if !s.ready {
		if len(s.pending) < portmapUDPMaxQueued {
			s.pending = append(s.pending, bytes.Clone(data))
		}
		s.mu.Unlock()
		return nil
	}
	conn := s.conn
	s.mu.Unlock()
	if _, err := conn.Write(data); err != nil {
		return err
	}
	if s.deadline != nil {
		_ = s.deadline.RefreshRead(conn)
	}
	return nil
}

// ServeUDP forwards UDP datagrams from address to target.
func ServeUDP(address, target string) error {
	addresses := parseAddresses(target)
	if len(addresses) == 0 {
		return nil
	}
	target = addresses[0]

	slog.Info("UDPMapping", "address", address, "target", target)

	localPort, err := strconv.Atoi(address)
	if err == nil {
		serverAddr := net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: localPort}
		localConn, err := net.ListenUDP("udp", &serverAddr)
		if err != nil {
			return err
		}
		defer localConn.Close()

		var srcAddr atomic.Pointer[netip.AddrPort]
		conn, err := netutil.DialUDP(target)
		if err != nil {
			return err
		}
		defer conn.Close()

		go func(conn net.Conn) {
			data := make([]byte, 1500)
			for {
				n, err := conn.Read(data)
				if err != nil {
					if errors.Is(err, net.ErrClosed) {
						return
					}
					slog.Error("UDP portmap upstream read failed", "err", err)
					time.Sleep(5 * time.Millisecond)
					continue
				}
				if ap := srcAddr.Load(); ap != nil {
					localConn.WriteToUDPAddrPort(data[:n], *ap)
				}
			}
		}(conn)

		data := make([]byte, 1500)
		for {
			n, ap, err := localConn.ReadFromUDPAddrPort(data)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return nil
				}
				srcAddr.Store(nil)
				slog.Error("UDP portmap read failed", "err", err)
				time.Sleep(5 * time.Millisecond)
				continue
			}
			apCopy := ap
			srcAddr.Store(&apCopy)
			conn.Write(data[:n])
		}
	}

	localConn, err := netutil.ListenUDP(address)
	if err != nil {
		slog.Error("UDP portmap listen failed", "address", address, "err", err)
		return err
	}
	defer localConn.Close()

	var udpLock sync.RWMutex
	udpMap := make(map[netip.AddrPort]*portmapUDPSession)
	dialSem := make(chan struct{}, portmapUDPMaxDialWorker)
	data := make([]byte, 1500)

	for {
		n, clientAddr, err := localConn.ReadFromUDPAddrPort(data)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			slog.Error("UDP portmap read failed", "err", err)
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if clientAddr.Addr().Is4In6() {
			clientAddr = netip.AddrPortFrom(clientAddr.Addr().Unmap(), clientAddr.Port())
		}

		udpLock.RLock()
		sess, ok := udpMap[clientAddr]
		udpLock.RUnlock()
		if ok {
			_ = sess.enqueueOrWrite(data[:n])
			continue
		}

		dl := netutil.NewDeadlineThrottler(portmapUDPIdleTimeout)
		sess = &portmapUDPSession{
			deadline: &dl,
			pending:  [][]byte{bytes.Clone(data[:n])},
		}

		udpLock.Lock()
		if existing, exists := udpMap[clientAddr]; exists {
			udpLock.Unlock()
			_ = existing.enqueueOrWrite(data[:n])
			continue
		}
		if len(udpMap) >= portmapUDPMaxSessions {
			udpLock.Unlock()
			slog.Warn("UDP portmap session limit", "client", clientAddr)
			continue
		}
		udpMap[clientAddr] = sess
		udpLock.Unlock()

		select {
		case dialSem <- struct{}{}:
		default:
			udpLock.Lock()
			if cur, exists := udpMap[clientAddr]; exists && cur == sess {
				delete(udpMap, clientAddr)
			}
			udpLock.Unlock()
			slog.Warn("UDP portmap dial concurrency limit", "client", clientAddr)
			continue
		}

		slog.Info("UDP portmap", "client", clientAddr, "target", target)
		go func(addr netip.AddrPort, sess *portmapUDPSession) {
			cleanup := func() {
				sess.mu.Lock()
				sess.closed = true
				sess.pending = nil
				sess.mu.Unlock()
				udpLock.Lock()
				if cur, exists := udpMap[addr]; exists && cur == sess {
					delete(udpMap, addr)
				}
				udpLock.Unlock()
			}

			remoteConn, dialErr := netutil.DialUDP(target)
			<-dialSem
			if dialErr != nil {
				slog.Error("UDP portmap dial failed", "target", target, "err", dialErr)
				cleanup()
				return
			}
			defer func() {
				cleanup()
				remoteConn.Close()
			}()

			sess.mu.Lock()
			sess.conn = remoteConn
			sess.mu.Unlock()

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
					if _, werr := remoteConn.Write(pkt); werr != nil {
						slog.Error("UDP portmap write failed", "err", werr)
						return
					}
				}
			}

			buf := make([]byte, 1500)
			_ = sess.deadline.ForceRead(remoteConn)
			for {
				rn, rerr := remoteConn.Read(buf)
				if rerr != nil {
					return
				}
				_ = sess.deadline.RefreshRead(remoteConn)
				localConn.WriteToUDPAddrPort(buf[:rn], addr)
			}
		}(clientAddr, sess)
	}
}
