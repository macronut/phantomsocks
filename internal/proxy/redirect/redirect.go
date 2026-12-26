package redirect

import (
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/proxy"
)

// ServeTCP listens for transparently redirected TCP connections.
func ServeTCP(address string) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		slog.Error("redirect listen failed", "address", address, "err", err)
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
			slog.Error("redirect accept failed", "address", address, "err", err)
			time.Sleep(backoff)
			continue
		}
		backoff = 0

		addr, err := packet.GetOriginalDST(conn.(*net.TCPConn))
		if err != nil {
			conn.Close()
			slog.Error("get original destination failed", "err", err)
			continue
		}

		if ipv4 := addr.IP.To4(); ipv4 != nil {
			addr.IP = ipv4
		}

		if dns.IsFakeIP(addr.IP) || addr.String() != conn.LocalAddr().String() {
			go proxy.TCPRedirect(conn, addr, "", nil)
		} else {
			conn.Close()
		}
	}
}

// ServeUDP is a placeholder for transparent UDP redirection.
func ServeUDP(address string) {}
