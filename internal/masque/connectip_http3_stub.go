//go:build masque && !quicgo

package masque

import "context"

// ConnectIPHTTP3Supported reports whether this binary supports RFC 9484 CONNECT-IP over HTTP/3 (-tags "masque quicgo").
func ConnectIPHTTP3Supported() bool {
	return false
}

func (m *ConnectIPEndpoint) establishHTTP3Session(context.Context) (*connectIPSession, error) {
	return nil, ErrConnectIPHTTP3NotEnabled
}
