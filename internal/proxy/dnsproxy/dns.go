package dnsproxy

import (
	"encoding/binary"
	"net"
	"net/http"

	"github.com/macronut/phantomsocks/internal/resolver"
)

// ServeUDP serves DNS queries over UDP on listenAddr.
func ServeUDP(listenAddr string) error {
	addr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	data := make([]byte, 512)
	for {
		n, clientAddr, err := conn.ReadFromUDP(data)
		if err != nil {
			continue
		}

		request := make([]byte, n)
		copy(request, data[:n])
		go func(clientAddr *net.UDPAddr, request []byte) {
			_, response := resolver.NSRequest(request, true)
			conn.WriteToUDP(response, clientAddr)
		}(clientAddr, request)
	}
}

// ServeTCP handles a single DNS-over-TCP client connection.
func ServeTCP(client net.Conn) {
	defer client.Close()

	var data [2048]byte
	n, err := client.Read(data[:])
	if err != nil {
		return
	}
	requestLen := int(binary.BigEndian.Uint16(data[:2]))
	if requestLen > n-2 {
		return
	}
	request := make([]byte, requestLen)
	copy(request, data[2:requestLen+2])

	_, response := resolver.NSRequest(request, true)
	responseLen := len(response)
	binary.BigEndian.PutUint16(data[:2], uint16(responseLen))
	copy(data[2:], response)
	client.Write(data[:responseLen+2])
}

// ServeDoH handles DNS-over-HTTPS requests.
func ServeDoH(w http.ResponseWriter, req *http.Request) {
	var data [2048]byte
	n, err := req.Body.Read(data[:])
	if err != nil {
		return
	}
	request := data[:n]
	_, response := resolver.NSRequest(request, true)

	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(response)
}
