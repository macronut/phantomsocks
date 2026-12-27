package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

const (
	doqALPN        = "doq"
	doqDefaultPort = "853"
	doqIdleTimeout = 60 * time.Second
)

// QUICPacketConnFunc opens a UDP PacketConn and resolves the target UDPAddr for dialing
// a QUIC-based DNS upstream (DoQ or DoH3).
type QUICPacketConnFunc func(ctx context.Context, address, serverName, defaultPort string) (net.PacketConn, *net.UDPAddr, error)

// doqConn represents an established QUIC connection capable of running RFC 9250 DoQ exchanges.
type doqConn interface {
	exchange(ctx context.Context, frame []byte) ([]byte, error)
	close() error
}

func withDefaultPort(host, defaultPort string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	return net.JoinHostPort(host, defaultPort)
}

func doqAddress(host string) string {
	return withDefaultPort(host, doqDefaultPort)
}

func resolveUDPAddr(ctx context.Context, address, defaultPort string) (*net.UDPAddr, error) {
	addr := withDefaultPort(address, defaultPort)
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return &net.UDPAddr{IP: ips[0].IP, Port: port, Zone: ips[0].Zone}, nil
}

func openDoQPacketConn(ctx context.Context, address, serverName, defaultPort string, packetConnFn QUICPacketConnFunc) (net.PacketConn, *net.UDPAddr, string, error) {
	var (
		pconn      net.PacketConn
		remoteAddr *net.UDPAddr
		err        error
	)
	if packetConnFn != nil {
		pconn, remoteAddr, err = packetConnFn(ctx, address, serverName, defaultPort)
		if err != nil {
			return nil, nil, "", err
		}
		network := "udp6"
		if remoteAddr.IP.To4() != nil {
			network = "udp4"
		}
		return pconn, remoteAddr, network, nil
	}

	remoteAddr, err = resolveUDPAddr(ctx, address, defaultPort)
	if err != nil {
		return nil, nil, "", err
	}
	network := "udp6"
	if remoteAddr.IP.To4() != nil {
		network = "udp4"
	}
	pconn, err = net.ListenPacket(network, ":0")
	if err != nil {
		return nil, nil, "", err
	}
	return pconn, remoteAddr, network, nil
}

func encodeDoQFrame(request []byte) ([]byte, [2]byte, error) {
	if len(request) == 0 || len(request) > 0xFFFF {
		return nil, [2]byte{}, errors.New("doq request size out of range")
	}
	var origID [2]byte
	if len(request) >= 2 {
		origID[0], origID[1] = request[0], request[1]
	}
	frame := make([]byte, len(request)+2)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(request)))
	copy(frame[2:], request)
	// RFC 9250 §4.2.1: clients MUST set the DNS Message ID to 0.
	if len(request) >= 2 {
		frame[2], frame[3] = 0, 0
	}
	return frame, origID, nil
}

func restoreDoQMessageID(response []byte, origID [2]byte) []byte {
	if len(response) >= 2 {
		response[0], response[1] = origID[0], origID[1]
	}
	return response
}

func readFramedDNS(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	response := make([]byte, msgLen)
	if _, err := io.ReadFull(r, response); err != nil {
		return nil, err
	}
	return response, nil
}

// LookupQUIC sends a DNS request over DNS-over-QUIC (RFC 9250).
func LookupQUIC(request []byte, address, serverName string) ([]byte, error) {
	addr := doqAddress(address)
	if serverName == "" {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			serverName = host
		} else {
			serverName = address
		}
	}
	tlsConf := &tls.Config{
		ServerName: serverName,
		NextProtos: []string{doqALPN},
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsDialTimeout)
	defer cancel()

	conn, err := dialDoQ(ctx, addr, tlsConf, nil, false)
	if err != nil {
		return nil, err
	}
	defer conn.close()

	frame, origID, err := encodeDoQFrame(request)
	if err != nil {
		return nil, err
	}
	resp, err := conn.exchange(ctx, frame)
	if err != nil {
		return nil, err
	}
	return restoreDoQMessageID(resp, origID), nil
}

func (u *Upstream) doqAddress() string {
	return doqAddress(u.URL.Host)
}

func (u *Upstream) getOrDialQUIC(ctx context.Context, failed doqConn, packetConnFn QUICPacketConnFunc) (doqConn, error) {
	u.quicMu.Lock()
	if failed != nil && u.quicConn == failed {
		u.quicConn = nil
		_ = failed.close()
	}
	if u.quicConn != nil {
		conn := u.quicConn
		u.quicMu.Unlock()
		return conn, nil
	}
	u.quicMu.Unlock()

	u.quicDialMu.Lock()
	defer u.quicDialMu.Unlock()

	u.quicMu.Lock()
	if u.quicConn != nil {
		conn := u.quicConn
		u.quicMu.Unlock()
		return conn, nil
	}
	u.quicMu.Unlock()

	conn, err := dialDoQ(ctx, u.doqAddress(), u.tlsConfig(), packetConnFn, true)
	if err != nil {
		return nil, err
	}

	u.quicMu.Lock()
	u.quicConn = conn
	u.quicMu.Unlock()
	return conn, nil
}

func (u *Upstream) lookupQUIC(request []byte, packetConnFn QUICPacketConnFunc) ([]byte, error) {
	frame, origID, err := encodeDoQFrame(request)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsDialTimeout)
	defer cancel()

	if u.Options.Hints&HintKeepAlive == 0 {
		conn, err := dialDoQ(ctx, u.doqAddress(), u.tlsConfig(), packetConnFn, false)
		if err != nil {
			return nil, err
		}
		defer conn.close()

		resp, err := conn.exchange(ctx, frame)
		if err != nil {
			return nil, err
		}
		return restoreDoQMessageID(resp, origID), nil
	}

	conn, err := u.getOrDialQUIC(ctx, nil, packetConnFn)
	if err != nil {
		return nil, err
	}
	resp, err := conn.exchange(ctx, frame)
	if err == nil {
		return restoreDoQMessageID(resp, origID), nil
	}

	// Retry once on a fresh QUIC connection if the reused connection went stale.
	conn, err = u.getOrDialQUIC(ctx, conn, packetConnFn)
	if err != nil {
		return nil, err
	}
	resp, err = conn.exchange(ctx, frame)
	if err != nil {
		u.quicMu.Lock()
		if u.quicConn == conn {
			u.quicConn = nil
			_ = conn.close()
		}
		u.quicMu.Unlock()
		return nil, err
	}
	return restoreDoQMessageID(resp, origID), nil
}
