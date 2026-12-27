package sniproxy

import (
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/tlsutil"
)

const sniHeaderReadTimeout = 15 * time.Second

// Serve handles reverse-proxy connections by extracting TLS SNI or HTTP Host.
func Serve(client net.Conn) {
	defer client.Close()

	_ = client.SetReadDeadline(time.Now().Add(sniHeaderReadTimeout))
	header, err := proxy.GetHeader(client)
	if err != nil {
		slog.Error("SNI proxy read header failed", "client", client.RemoteAddr(), "err", err)
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	var host string
	var port int
	if len(header) > 0 && header[0] == 0x16 {
		offset, length, _ := tlsutil.GetSNI(header)
		if length == 0 {
			return
		}
		host = string(header[offset : offset+length])
		port = 443
	} else {
		offset, length := tlsutil.GetHost(header)
		if length == 0 {
			return
		}
		rawHost := string(header[offset : offset+length])
		if h, p, splitErr := net.SplitHostPort(rawHost); splitErr == nil {
			host = h
			port, err = strconv.Atoi(p)
			if err != nil || port < 1 || port > 65535 {
				return
			}
		} else {
			host = netutil.CleanHost(rawHost)
			port = 80
		}
		if net.ParseIP(host) != nil {
			return
		}
	}

	proxy.TCPRedirect(client, &net.TCPAddr{Port: port}, host, header)
}
