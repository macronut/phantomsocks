package dnsproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/macronut/phantomsocks/internal/resolver"
)

const (
	dnsUDPBufferSize   = 4096
	dnsUDPMaxWorkers   = 128
	dnsTCPIdleTimeout  = 10 * time.Second
	dnsMaxTCPMsgLength = 2046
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

	sem := make(chan struct{}, dnsUDPMaxWorkers)
	data := make([]byte, dnsUDPBufferSize)
	for {
		n, clientAddr, err := conn.ReadFromUDPAddrPort(data)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}

		select {
		case sem <- struct{}{}:
			request := bytes.Clone(data[:n])
			go func() {
				defer func() { <-sem }()
				_, response := resolver.NSRequest(request, true)
				if len(response) > 0 {
					conn.WriteToUDPAddrPort(response, clientAddr)
				}
			}()
		default:
		}
	}
}

func readTCPDNSMessage(r io.Reader, scratch []byte) ([]byte, error) {
	if _, err := io.ReadFull(r, scratch[:2]); err != nil {
		return nil, err
	}
	msgLen := int(binary.BigEndian.Uint16(scratch[:2]))
	if msgLen < 12 {
		return nil, io.ErrUnexpectedEOF
	}
	if msgLen <= dnsMaxTCPMsgLength {
		if _, err := io.ReadFull(r, scratch[2:2+msgLen]); err != nil {
			return nil, err
		}
		return bytes.Clone(scratch[2 : 2+msgLen]), nil
	}
	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func writeTCPDNSMessage(w io.Writer, msg, scratch []byte) error {
	n := len(msg)
	if n == 0 || n > 0xFFFF {
		return io.ErrShortWrite
	}
	if n+2 <= len(scratch) {
		binary.BigEndian.PutUint16(scratch[:2], uint16(n))
		copy(scratch[2:], msg)
		_, err := w.Write(scratch[:n+2])
		return err
	}
	frame := make([]byte, 2+n)
	binary.BigEndian.PutUint16(frame[:2], uint16(n))
	copy(frame[2:], msg)
	_, err := w.Write(frame)
	return err
}

// ServeTCP handles DNS-over-TCP queries on client, reusing the connection for pipelined/keep-alive queries.
func ServeTCP(client net.Conn) {
	defer client.Close()

	var data [2048]byte
	for {
		_ = client.SetReadDeadline(time.Now().Add(dnsTCPIdleTimeout))
		request, err := readTCPDNSMessage(client, data[:])
		if err != nil {
			return
		}
		_, response := resolver.NSRequest(request, true)
		_ = client.SetWriteDeadline(time.Now().Add(dnsTCPIdleTimeout))
		if err := writeTCPDNSMessage(client, response, data[:]); err != nil {
			return
		}
		_ = client.SetWriteDeadline(time.Time{})
	}
}

// ServeDoH handles DNS-over-HTTPS requests.
func ServeDoH(w http.ResponseWriter, req *http.Request) {
	const maxDNSMessage = 0xFFFF
	req.Body = http.MaxBytesReader(w, req.Body, maxDNSMessage)
	request, err := io.ReadAll(req.Body)
	if err != nil || len(request) == 0 {
		http.Error(w, "invalid dns message", http.StatusBadRequest)
		return
	}
	_, response := resolver.NSRequest(request, true)

	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(response)
}
