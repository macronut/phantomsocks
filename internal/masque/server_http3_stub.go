//go:build masque && !quicgo

package masque

import (
	"crypto/tls"
	"io"
	"net/http"
)

func oversizedDatagram(error) bool { return false }

func startHTTP3(string, tls.Certificate, http.Handler) (io.Closer, error) {
	return nil, ErrConnectIPHTTP3NotEnabled
}
func takeHTTP3Stream(http.ResponseWriter) datagramStream { return nil }
