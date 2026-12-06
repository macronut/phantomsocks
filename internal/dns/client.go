package dns

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"
)

// TCPDialFunc dials a TCP DNS upstream and writes the length-prefixed DNS payload.
type TCPDialFunc func(address string, payload []byte) (net.Conn, error)

// TFODialFunc dials a TCP Fast Open DNS upstream with the length-prefixed payload.
type TFODialFunc func(addr *net.TCPAddr, payload []byte) (net.Conn, error)

// LookupTCP sends a DNS request over TCP, using dialFn when provided.
func LookupTCP(request []byte, address string, dialFn TCPDialFunc) ([]byte, error) {
	data := make([]byte, 1024)
	binary.BigEndian.PutUint16(data[:2], uint16(len(request)))
	copy(data[2:], request)

	var (
		conn net.Conn
		err  error
	)
	if dialFn != nil {
		conn, err = dialFn(address, data[:len(request)+2])
	} else {
		conn, err = net.DialTimeout("tcp", address, 5*time.Second)
		if err == nil {
			_, err = conn.Write(data[:len(request)+2])
		}
	}
	if err != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, err
	}
	defer conn.Close()

	n, err := conn.Read(data)
	if err != nil || n < 2 {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(data[:2]) + 2)
	recvLen := n
	for recvLen < length && n > 0 {
		n, err = conn.Read(data[recvLen:])
		if err != nil {
			return nil, err
		}
		recvLen += n
	}
	return data[2:recvLen], nil
}

// LookupTCPDNS64 queries an A record over TCP and synthesizes AAAA answers using prefix.
func LookupTCPDNS64(request []byte, address string, offset int, prefix []byte, dialFn TCPDialFunc) ([]byte, error) {
	response6 := make([]byte, 1024)
	offset6 := offset
	offset4 := offset

	binary.BigEndian.PutUint16(request[offset-4:offset-2], 1)
	response, err := LookupTCP(request, address, dialFn)
	if err != nil {
		return nil, err
	}

	copy(response6, response[:offset])
	binary.BigEndian.PutUint16(response6[offset-4:offset-2], 28)

	count := int(binary.BigEndian.Uint16(response[6:8]))
	for range count {
		for {
			if offset >= len(response) {
				slog.Debug("DNS64 truncated response", "offset", offset)
				return nil, nil
			}
			length := response[offset]
			offset++
			if length == 0 {
				break
			}
			if length < 63 {
				offset += int(length)
				if offset+2 > len(response) {
					slog.Debug("DNS64 truncated response", "offset", offset)
					return nil, nil
				}
			} else {
				offset++
				break
			}
		}
		if offset+2 > len(response) {
			slog.Debug("DNS64 truncated response", "offset", offset)
			return nil, nil
		}

		copy(response6[offset6:], response[offset4:offset])
		offset6 += offset - offset4
		offset4 = offset

		aType := binary.BigEndian.Uint16(response[offset : offset+2])
		offset += 8
		if offset+2 > len(response) {
			slog.Debug("DNS64 truncated response", "offset", offset)
			return nil, nil
		}
		dataLen := binary.BigEndian.Uint16(response[offset : offset+2])
		offset += 2

		offset += int(dataLen)
		if aType == 1 {
			if offset > len(response) {
				slog.Debug("DNS64 truncated response", "offset", offset)
				return nil, nil
			}
			binary.BigEndian.PutUint16(response6[offset6:], 28)
			offset6 += 2
			offset4 += 2
			copy(response6[offset6:], response[offset4:offset4+6])
			offset6 += 6
			offset4 += 6
			binary.BigEndian.PutUint16(response6[offset6:], dataLen+12)
			offset6 += 2
			offset4 += 2

			copy(response6[offset6:], prefix[:12])
			offset6 += 12
			copy(response6[offset6:], response[offset4:offset])
			offset6 += offset - offset4
			offset4 = offset
		} else {
			copy(response6[offset6:], response[offset4:offset])
			offset6 += offset - offset4
			offset4 = offset
		}
	}

	return response6[:offset6], nil
}

// LookupUDP sends a DNS request over UDP, optionally ignoring replies faster than delay ms.
func LookupUDP(request []byte, address string, delay int) ([]byte, error) {
	return lookupUDP(request, address, delay > 0, time.Duration(delay)*time.Millisecond)
}

func lookupUDP(request []byte, address string, useDelay bool, deadline time.Duration) ([]byte, error) {
	conn, err := net.Dial("udp", address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	start := time.Now()
	if _, err = conn.Write(request); err != nil {
		return nil, err
	}
	conn.SetReadDeadline(start.Add(5 * time.Second))
	response := make([]byte, 1024)

	if request[11] == 0 {
		for {
			n, err := conn.Read(response)
			if err != nil {
				return nil, err
			}
			if useDelay && time.Since(start) < deadline {
				slog.Debug("DNS ignore fast reply", "address", address)
				continue
			}
			return response[:n], nil
		}
	}

	var n int
	for {
		n, err = conn.Read(response)
		if err != nil {
			return nil, err
		}
		if useDelay && time.Since(start) < deadline {
			slog.Debug("DNS ignore fast reply", "address", address)
			continue
		}
		if request[11] == 0 || response[11] > 0 {
			break
		}
	}
	return response[:n], nil
}

// LookupTLS sends a DNS request over DNS-over-TLS.
func LookupTLS(request []byte, address string) ([]byte, error) {
	conf := &tls.Config{
		InsecureSkipVerify: true,
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, conf)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	data := make([]byte, 1024)
	binary.BigEndian.PutUint16(data[:2], uint16(len(request)))
	copy(data[2:], request)

	if _, err = conn.Write(data[:len(request)+2]); err != nil {
		return nil, err
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(data)
	if err != nil || n < 2 {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(data[:2]) + 2)
	recvLen := n
	for recvLen < length && n > 0 {
		n, err = conn.Read(data[recvLen:])
		if err != nil {
			return nil, err
		}
		recvLen += n
	}
	return data[2:recvLen], nil
}

// LookupHTTPS sends a DNS request over DNS-over-HTTPS.
func LookupHTTPS(request []byte, u *url.URL, serverName string) ([]byte, error) {
	if serverName == "" {
		serverName = u.Hostname()
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   tlsConfig,
			ForceAttemptHTTP2: true,
		},
	}

	endpoint := fmt.Sprintf("https://%s%s", u.Host, u.Path)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewBuffer(request))
	if err != nil {
		return nil, err
	}

	req.Header.Add("Accept", "application/dns-message")
	req.Header.Add("Content-Type", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	return body, nil
}

// LookupTFO sends a DNS request over TCP Fast Open using dialFn.
func LookupTFO(request []byte, address string, dialFn TFODialFunc) ([]byte, error) {
	data := make([]byte, max(1024, len(request)+2))
	binary.BigEndian.PutUint16(data[:2], uint16(len(request)))
	copy(data[2:], request)

	addr, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		return nil, err
	}
	conn, err := dialFn(addr, data[:len(request)+2])
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(dnsDialTimeout))

	n, err := conn.Read(data)
	if err != nil {
		return nil, err
	}
	if n < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	length := int(binary.BigEndian.Uint16(data[:2])) + 2
	if length > len(data) {
		resized := make([]byte, length)
		copy(resized, data[:n])
		data = resized
	}
	recvLen := n
	for recvLen < length && n > 0 {
		n, err = conn.Read(data[recvLen:])
		if err != nil {
			return nil, err
		}
		recvLen += n
	}
	return data[2:recvLen], nil
}
