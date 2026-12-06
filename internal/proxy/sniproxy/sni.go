package sniproxy

import (
	"log/slog"
	"net"
	"strconv"
	"strings"

	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/tlsutil"
)

// Serve handles reverse-proxy connections by extracting TLS SNI or HTTP Host.
func Serve(client net.Conn) {
	defer client.Close()

	header, err := proxy.GetHeader(client)
	if err != nil {
		slog.Error("SNI proxy read header failed", "client", client.RemoteAddr(), "err", err)
		return
	}

	var host string
	var port int
	if header != nil && header[0] == 0x16 {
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
		host = string(header[offset : offset+length])
		portStart := strings.Index(host, ":")
		if portStart == -1 {
			port = 80
		} else {
			port, err = strconv.Atoi(host[portStart+1:])
			if err != nil {
				return
			}
			host = host[:portStart]
		}
		if net.ParseIP(host) != nil {
			return
		}
	}

	proxy.TCPRedirect(client, &net.TCPAddr{Port: port}, host, header)
}
