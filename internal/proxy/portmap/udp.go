package portmap

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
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
			bufPtr := netutil.GetUDPBuf()
			defer netutil.PutUDPBuf(bufPtr)
			data := *bufPtr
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

		bufPtr := netutil.GetUDPBuf()
		defer netutil.PutUDPBuf(bufPtr)
		data := *bufPtr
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

	table := netutil.NewAsyncUDPTable[netip.AddrPort](
		portmapUDPMaxSessions,
		portmapUDPMaxDialWorker,
		portmapUDPMaxQueued,
		portmapUDPIdleTimeout,
	)
	bufPtr := netutil.GetUDPBuf()
	defer netutil.PutUDPBuf(bufPtr)
	data := *bufPtr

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

		if found, _ := table.WriteExisting(clientAddr, data[:n]); found {
			continue
		}

		addr := clientAddr
		err = table.Start(
			addr,
			[][]byte{bytes.Clone(data[:n])},
			func() (net.Conn, error) {
				conn, dialErr := netutil.DialUDP(target)
				if dialErr != nil {
					slog.Error("UDP portmap dial failed", "target", target, "err", dialErr)
				}
				return conn, dialErr
			},
			nil,
			func(sess *netutil.AsyncUDPSession, remoteConn net.Conn) {
				bufPtr := netutil.GetUDPBuf()
				defer netutil.PutUDPBuf(bufPtr)
				buf := *bufPtr
				_ = sess.Deadline.ForceRead(remoteConn)
				for {
					rn, rerr := remoteConn.Read(buf)
					if rerr != nil {
						return
					}
					_ = sess.Deadline.RefreshRead(remoteConn)
					localConn.WriteToUDPAddrPort(buf[:rn], addr)
				}
			},
		)
		if errors.Is(err, netutil.ErrUDPSessionLimit) {
			slog.Warn("UDP portmap session limit", "client", addr)
		} else if errors.Is(err, netutil.ErrUDPDialLimit) {
			slog.Warn("UDP portmap dial concurrency limit", "client", addr)
		} else if err == nil {
			slog.Info("UDP portmap", "client", addr, "target", target)
		}
	}
}
