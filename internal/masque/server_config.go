package masque

import (
	"github.com/macronut/phantomsocks/internal/tunnel"
	"io"
	"net"
)

// ServerConfig describes a single TLS endpoint shared by HTTP/2 and HTTP/3.
type ServerConfig struct {
	Listen, PublicKey, PrivateKey, Username, Password string
	MTU                                               int
	Tunnel                                            *tunnel.Settings
}

type Bridge interface {
	io.Closer
	InjectInbound([]byte) error
}

type OpenBridge func(mtu int, send func([]byte, int)) (Bridge, error)

// OpenUDP applies the same target and policy checks as the HTTP/1.1 proxy.
// A nonzero status is an HTTP error to return before accepting the stream.
type OpenUDP func(path string) (net.Conn, int)
