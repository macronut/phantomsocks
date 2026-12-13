//go:build !masque

package masque

import "github.com/macronut/phantomsocks/internal/tunnel"

// ConnectIPSupported reports whether this binary was built with RFC 9484 CONNECT-IP support.
func ConnectIPSupported() bool {
	return false
}

// ConnectIPHTTP3Supported reports whether this binary supports RFC 9484 CONNECT-IP over HTTP/3.
func ConnectIPHTTP3Supported() bool {
	return false
}

// NewConnectIP returns ErrConnectIPNotEnabled when built without -tags masque.
func NewConnectIP(ConnectIPConfig) (tunnel.Endpoint, error) {
	return nil, ErrConnectIPNotEnabled
}
