//go:build !quicgo

package proxy

import (
	"errors"
	"net"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/packet"
)

// ErrHTTP3NotEnabled is returned when an HTTP/3 proxy outbound is used without -tags quicgo.
var ErrHTTP3NotEnabled = errors.New("HTTP/3 proxy support requires building with -tags quicgo")

// HTTP3Supported reports whether this binary was built with HTTP/3 proxy support (RFC 9114 + RFC 9298).
func HTTP3Supported() bool {
	return false
}

func dialHTTP3ProxyTCP(*config.Outbound, string, int, []byte) (net.Conn, packet.PacketSender, error) {
	return nil, nil, ErrHTTP3NotEnabled
}

func dialHTTP3ProxyUDP(*config.Outbound, string, int, time.Time) (net.Conn, error) {
	return nil, ErrHTTP3NotEnabled
}
