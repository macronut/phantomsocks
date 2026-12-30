package tproxy

import (
	"log/slog"
	"net"
	"time"

	gotproxy "github.com/macronut/go-tproxy"

	"github.com/macronut/phantomsocks/internal/netutil"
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
	for {
		conn, err := netutil.AcceptWithBackoff(l, nil, func(err error, _ time.Duration) {
			slog.Error("TProxy(TCP) accept failed", "err", err)
		})
		if err != nil {
			return
		}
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
