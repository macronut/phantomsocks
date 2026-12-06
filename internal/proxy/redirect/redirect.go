package redirect

import (
	"log/slog"
	"net"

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
	for {
		conn, err := l.Accept()
		if err != nil {
			slog.Error("redirect accept failed", "address", address, "err", err)
			panic(err)
		}

		addr, err := packet.GetOriginalDST(conn.(*net.TCPConn))
		if err != nil {
			conn.Close()
			slog.Error("get original destination failed", "err", err)
			continue
		}

		if ipv4 := addr.IP.To4(); ipv4 != nil {
			addr.IP = ipv4
		}

		if addr.IP[0] == dns.VirtualAddrPrefix || addr.String() != conn.LocalAddr().String() {
			go proxy.TCPRedirect(conn, addr, "", nil)
		} else {
			conn.Close()
		}
	}
}

// ServeUDP is a placeholder for transparent UDP redirection.
func ServeUDP(address string) {}
