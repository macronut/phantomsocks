package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

var dnsUDPBufPool = sync.Pool{
	New: func() any {
		return new([4096]byte)
	},
}

// TCPDialFunc dials a TCP DNS upstream and writes the length-prefixed DNS payload.
type TCPDialFunc func(address string, payload []byte) (net.Conn, error)

// TFODialFunc dials a TCP Fast Open DNS upstream with the length-prefixed payload.
type TFODialFunc func(addr *net.TCPAddr, payload []byte) (net.Conn, error)

// UDPDialFunc dials a UDP connection to a DNS upstream address.
type UDPDialFunc func(ctx context.Context, address string) (net.Conn, error)

// StreamDialFunc dials a raw TCP stream to address (with optional TLS serverName) for DoT or DoH.
type StreamDialFunc func(ctx context.Context, address, serverName string) (net.Conn, error)

// Dialers supplies optional outbound-aware dialers for all DNS upstream transports.
type Dialers struct {
	DialUDP        UDPDialFunc
	DialTCP        TCPDialFunc
	DialTFO        TFODialFunc
	DialStream     StreamDialFunc
	OpenPacketConn QUICPacketConnFunc
	PreferHTTP3    func(address, serverName string) bool
}

func (d *Dialers) udpDialer() UDPDialFunc {
	if d == nil {
		return nil
	}
	return d.DialUDP
}

func (d *Dialers) tcpDialer() TCPDialFunc {
	if d == nil {
		return nil
	}
	return d.DialTCP
}

func (d *Dialers) tfoDialer() TFODialFunc {
	if d == nil {
		return nil
	}
	return d.DialTFO
}

func (d *Dialers) streamDialer() StreamDialFunc {
	if d == nil {
		return nil
	}
	return d.DialStream
}

func (d *Dialers) packetConnFunc() QUICPacketConnFunc {
	if d == nil {
		return nil
	}
	return d.OpenPacketConn
}

// LookupTCP sends a DNS request over TCP, using dialFn when provided.
func LookupTCP(request []byte, address string, dialFn TCPDialFunc) ([]byte, error) {
	if len(request) == 0 || len(request) > 0xFFFF {
		return nil, errors.New("dns tcp request size out of range")
	}
	frame := make([]byte, len(request)+2)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(request)))
	copy(frame[2:], request)

	var (
		conn net.Conn
		err  error
	)
	if dialFn != nil {
		conn, err = dialFn(address, frame)
	} else {
		conn, err = net.DialTimeout("tcp", address, dnsDialTimeout)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(dnsDialTimeout))
			_, err = conn.Write(frame)
		}
	}
	if err != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, err
	}
	defer conn.Close()

	if err := conn.SetReadDeadline(time.Now().Add(dnsDialTimeout)); err != nil {
		return nil, err
	}
	return readFramedDNS(conn)
}

// LookupTCPDNS64 queries an A record over TCP and synthesizes AAAA answers using prefix.
func LookupTCPDNS64(request []byte, address string, offset int, prefix []byte, dialFn TCPDialFunc) ([]byte, error) {
	if offset < 16 || offset > len(request) || len(prefix) < 12 {
		return nil, errors.New("invalid DNS64 request parameters")
	}

	req := bytes.Clone(request)
	binary.BigEndian.PutUint16(req[offset-4:offset-2], 1)
	response, err := LookupTCP(req, address, dialFn)
	if err != nil {
		return nil, err
	}
	if len(response) < offset {
		return nil, errors.New("DNS64 truncated response")
	}

	response6 := make([]byte, 0, len(response)+64)
	response6 = append(response6, response[:offset]...)
	binary.BigEndian.PutUint16(response6[offset-4:offset-2], 28)
	offset4 := offset

	count := int(binary.BigEndian.Uint16(response[6:8]))
	for range count {
		for {
			if offset >= len(response) {
				slog.Debug("DNS64 truncated response", "offset", offset)
				return nil, errors.New("DNS64 truncated response")
			}
			length := response[offset]
			offset++
			if length == 0 {
				break
			}
			if length&0xC0 == 0 {
				offset += int(length)
				if offset+2 > len(response) {
					slog.Debug("DNS64 truncated response", "offset", offset)
					return nil, errors.New("DNS64 truncated response")
				}
			} else if length&0xC0 == 0xC0 {
				offset++
				if offset > len(response) {
					slog.Debug("DNS64 truncated response", "offset", offset)
					return nil, errors.New("DNS64 truncated response")
				}
				break
			} else {
				slog.Debug("DNS64 invalid label", "length", length)
				return nil, errors.New("DNS64 invalid label")
			}
		}
		if offset+10 > len(response) {
			slog.Debug("DNS64 truncated response", "offset", offset)
			return nil, errors.New("DNS64 truncated response")
		}

		response6 = append(response6, response[offset4:offset]...)
		offset4 = offset

		aType := binary.BigEndian.Uint16(response[offset : offset+2])
		dataLen := binary.BigEndian.Uint16(response[offset+8 : offset+10])
		offset += 10
		if offset+int(dataLen) > len(response) {
			slog.Debug("DNS64 truncated response", "offset", offset)
			return nil, errors.New("DNS64 truncated response")
		}
		offset += int(dataLen)
		if aType == 1 && dataLen == 4 {
			response6 = binary.BigEndian.AppendUint16(response6, 28)
			response6 = append(response6, response[offset4+2:offset4+8]...)
			response6 = binary.BigEndian.AppendUint16(response6, dataLen+12)
			response6 = append(response6, prefix[:12]...)
			response6 = append(response6, response[offset4+10:offset]...)
			offset4 = offset
		} else {
			response6 = append(response6, response[offset4:offset]...)
			offset4 = offset
		}
	}

	return response6, nil
}

// LookupUDP sends a DNS request over UDP, optionally ignoring replies faster than delay ms.
func LookupUDP(request []byte, address string, delay int) ([]byte, error) {
	return lookupUDP(request, address, delay > 0, time.Duration(delay)*time.Millisecond, nil)
}

func lookupUDP(request []byte, address string, useDelay bool, deadline time.Duration, dialUDP UDPDialFunc) ([]byte, error) {
	if len(request) < 12 {
		return nil, errors.New("dns udp request shorter than header")
	}
	var (
		conn net.Conn
		err  error
	)
	if dialUDP != nil {
		ctx, cancel := context.WithTimeout(context.Background(), dnsDialTimeout)
		conn, err = dialUDP(ctx, address)
		cancel()
	} else {
		conn, err = net.Dial("udp", address)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	start := time.Now()
	if _, err = conn.Write(request); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(start.Add(dnsDialTimeout))
	bufPtr := dnsUDPBufPool.Get().(*[4096]byte)
	defer dnsUDPBufPool.Put(bufPtr)
	response := bufPtr[:]

	wantAdditional := request[11] != 0
	for {
		n, err := conn.Read(response)
		if err != nil {
			return nil, err
		}
		if useDelay && time.Since(start) < deadline {
			slog.Debug("DNS ignore fast reply", "address", address)
			continue
		}
		if !wantAdditional || (n >= 12 && response[11] > 0) {
			return bytes.Clone(response[:n]), nil
		}
	}
}

// LookupTLS sends a DNS request over DNS-over-TLS.
func LookupTLS(request []byte, address string) ([]byte, error) {
	serverName := address
	if host, _, err := net.SplitHostPort(address); err == nil {
		serverName = host
	}
	conf := &tls.Config{
		ServerName: serverName,
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: dnsDialTimeout}, "tcp", address, conf)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	return exchangeFramedDNS(conn, request)
}

// LookupHTTPS sends a DNS request over DNS-over-HTTPS.
func LookupHTTPS(request []byte, u *url.URL, serverName string) ([]byte, error) {
	if serverName == "" {
		serverName = u.Hostname()
	}
	return lookupHTTPS(request, u, &tls.Config{
		ServerName: serverName,
	})
}

func readDoHResponse(resp *http.Response) ([]byte, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH unexpected status: %s", resp.Status)
	}
	const maxDNSWire = 0xFFFF
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSWire+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDNSWire {
		return nil, fmt.Errorf("DoH response exceeds %d bytes", maxDNSWire)
	}
	return body, nil
}

func lookupHTTPS(request []byte, u *url.URL, tlsConfig *tls.Config) ([]byte, error) {
	tr := &http.Transport{
		TLSClientConfig:   tlsConfig,
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   dnsDialTimeout,
		Transport: tr,
	}

	req, err := newDoHRequest(u, request)
	if err != nil {
		return nil, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return readDoHResponse(resp)
}

// WriteFramedDNS writes a 2-byte big-endian length-prefixed DNS wire message
// to w, formatting into scratch when large enough to avoid a heap allocation.
func WriteFramedDNS(w io.Writer, msg, scratch []byte) error {
	n := len(msg)
	if n == 0 || n > 0xFFFF {
		return io.ErrShortWrite
	}
	var frame []byte
	if n+2 <= len(scratch) {
		frame = scratch[:n+2]
	} else {
		frame = make([]byte, n+2)
	}
	binary.BigEndian.PutUint16(frame[:2], uint16(n))
	copy(frame[2:], msg)
	for len(frame) > 0 {
		nw, err := w.Write(frame)
		if err != nil {
			return err
		}
		if nw == 0 {
			return io.ErrShortWrite
		}
		frame = frame[nw:]
	}
	return nil
}

// LookupTFO sends a DNS request over TCP Fast Open using dialFn.
func LookupTFO(request []byte, address string, dialFn TFODialFunc) ([]byte, error) {
	if len(request) == 0 || len(request) > 0xFFFF {
		return nil, errors.New("dns tfo request size out of range")
	}
	frame := make([]byte, len(request)+2)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(request)))
	copy(frame[2:], request)

	addr, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		return nil, err
	}
	conn, err := dialFn(addr, frame)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(dnsDialTimeout))
	return readFramedDNS(conn)
}
