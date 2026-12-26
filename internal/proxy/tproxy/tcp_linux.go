package tproxy

import (
	"errors"
	"log/slog"
	"net"
	"time"

	gotproxy "github.com/macronut/go-tproxy"

	"github.com/macronut/phantomsocks/internal/proxy"
)

// ServeTCP listens for transparent TCP connections via Linux TPROXY.
func ServeTCP(address string) {
	laddr, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		slog.Error("TProxy(TCP) resolve address failed", "address", address, "err", err)
		panic(err)
	}
	l, err := gotproxy.ListenTCP("tcp", laddr)
	if err != nil {
		slog.Error("TProxy(TCP) listen failed", "address", address, "err", err)
		panic(err)
	}
	var backoff time.Duration
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff < time.Second {
				backoff *= 2
			}
			slog.Error("TProxy(TCP) accept failed", "err", err)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		go func() {
			addr := conn.LocalAddr().(*net.TCPAddr)
			raddr := conn.RemoteAddr().(*net.TCPAddr)
			if addr.IP.Equal(raddr.IP) {
				conn.Close()
				return
			}

			tcpAddr := net.TCPAddr{IP: addr.IP, Port: addr.Port}
			if ip4 := addr.IP.To4(); ip4 != nil {
				tcpAddr.IP = ip4
			}

			proxy.TCPRedirect(conn, &tcpAddr, "", nil)
		}()
	}
}
