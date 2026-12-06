package socks5

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
)

// SOCKS5 reply codes (RFC 1928 REP field).
const (
	RepSucceeded            byte = 0x00
	RepGeneralFailure       byte = 0x01
	RepNotAllowed           byte = 0x02
	RepNetworkUnreachable   byte = 0x03
	RepHostUnreachable      byte = 0x04
	RepConnectionRefused    byte = 0x05
	RepTTLExpired           byte = 0x06
	RepCommandNotSupported  byte = 0x07
	RepAddrTypeNotSupported byte = 0x08
)

// ErrAddrTypeNotSupported is returned when a SOCKS5 request carries an unsupported ATYP.
var ErrAddrTypeNotSupported = errors.New("socks5 address type not supported")

// ConnectReply builds a successful SOCKS5 CONNECT reply bound to 0.0.0.0:0.
func ConnectReply() []byte {
	return AddrReply(RepSucceeded, &net.TCPAddr{IP: net.IPv4zero})
}

// UDPAssociateReply builds a SOCKS5 UDP ASSOCIATE reply using the local address of client.
func UDPAssociateReply(client net.Conn) []byte {
	la, ok := client.LocalAddr().(*net.TCPAddr)
	if !ok {
		return AddrReply(RepGeneralFailure, &net.TCPAddr{})
	}
	return AddrReply(RepSucceeded, la)
}

// HandshakeReply returns the initial SOCKS5 reply for cmd.
func HandshakeReply(cmd byte, client net.Conn) []byte {
	switch cmd {
	case 1, 5: // CONNECT, UDP IN TCP
		return ConnectReply()
	case 3: // UDP ASSOCIATE
		return UDPAssociateReply(client)
	case 2: // BIND: first reply is sent after listen
		return nil
	default:
		la, ok := client.LocalAddr().(*net.TCPAddr)
		if !ok {
			la = &net.TCPAddr{}
		}
		return AddrReply(RepCommandNotSupported, la)
	}
}

// AddrReply encodes a SOCKS5 reply packet containing rep and addr.
func AddrReply(rep byte, addr *net.TCPAddr) []byte {
	if ip4 := addr.IP.To4(); ip4 != nil {
		reply := make([]byte, 10)
		reply[0], reply[1], reply[3] = 5, rep, 1
		copy(reply[4:8], ip4)
		binary.BigEndian.PutUint16(reply[8:10], uint16(addr.Port))
		return reply
	}
	reply := make([]byte, 22)
	reply[0], reply[1], reply[3] = 5, rep, 4
	copy(reply[4:20], addr.IP.To16())
	binary.BigEndian.PutUint16(reply[20:22], uint16(addr.Port))
	return reply
}

// EncodeAuth pre-encodes a SOCKS5 RFC 1929 username/password subnegotiation payload.
// It returns an empty string when both user and password are empty.
func EncodeAuth(user, password string) (string, error) {
	if user == "" && password == "" {
		return "", nil
	}
	if len(user) > 255 || len(password) > 255 {
		return "", errors.New("socks5 credentials exceed 255 bytes")
	}
	req := make([]byte, 3+len(user)+len(password))
	req[0] = 0x01
	req[1] = byte(len(user))
	copy(req[2:2+len(user)], user)
	req[2+len(user)] = byte(len(password))
	copy(req[3+len(user):], password)
	return string(req), nil
}

// NegotiateAuth performs client-side SOCKS5 authentication negotiation using a
// pre-encoded RFC 1929 payload from EncodeAuth (or "" for no-auth), returning
// the total number of bytes written to conn.
func NegotiateAuth(conn net.Conn, auth string) (int, error) {
	errInvalidProxy := errors.New("invalid proxy")
	var b [2]byte

	if auth == "" {
		n, err := conn.Write([]byte{0x05, 0x01, 0x00})
		if err != nil {
			return n, err
		}
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return n, err
		}
		if b[0] != 0x05 || b[1] != 0x00 {
			return n, errInvalidProxy
		}
		return n, nil
	}

	written, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	if err != nil {
		return written, err
	}
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return written, err
	}
	if b[0] != 0x05 {
		return written, errInvalidProxy
	}
	switch b[1] {
	case 0x00:
		return written, nil
	case 0x02:
	default:
		return written, errInvalidProxy
	}

	n, err := io.WriteString(conn, auth)
	written += n
	if err != nil {
		return written, err
	}
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return written, err
	}
	if b[0] != 0x01 || b[1] != 0x00 {
		return written, errInvalidProxy
	}
	return written, nil
}

// Negotiate performs client-side SOCKS5 authentication negotiation.
func Negotiate(conn net.Conn, user, password string) error {
	auth, err := EncodeAuth(user, password)
	if err != nil {
		return err
	}
	_, err = NegotiateAuth(conn, auth)
	return err
}

// ReadAddrReply reads a SOCKS5 reply packet and parses its reply code and bound address.
func ReadAddrReply(conn net.Conn) (byte, *net.TCPAddr, error) {
	errInvalidProxy := errors.New("invalid proxy")
	var b [264]byte

	if _, err := io.ReadFull(conn, b[:4]); err != nil {
		return 0, nil, err
	}
	if b[0] != 0x05 {
		return 0, nil, errInvalidProxy
	}
	rep := b[1]

	var addr net.TCPAddr
	switch b[3] {
	case 0x01:
		if _, err := io.ReadFull(conn, b[4:10]); err != nil {
			return rep, nil, err
		}
		addr.IP = net.IP(b[4:8])
		addr.Port = int(binary.BigEndian.Uint16(b[8:10]))
	case 0x03:
		if _, err := io.ReadFull(conn, b[4:5]); err != nil {
			return rep, nil, err
		}
		hostLen := int(b[4])
		if _, err := io.ReadFull(conn, b[5:7+hostLen]); err != nil {
			return rep, nil, err
		}
		addr.IP = net.ParseIP(string(b[5 : 5+hostLen]))
		addr.Port = int(binary.BigEndian.Uint16(b[5+hostLen : 7+hostLen]))
	case 0x04:
		if _, err := io.ReadFull(conn, b[4:22]); err != nil {
			return rep, nil, err
		}
		addr.IP = net.IP(b[4:20])
		addr.Port = int(binary.BigEndian.Uint16(b[20:22]))
	default:
		return rep, nil, errInvalidProxy
	}
	return rep, &addr, nil
}

// ServerNegotiate reads the client's SOCKS5 method list (after VER=0x05) and accepts no-auth.
func ServerNegotiate(conn net.Conn) error {
	var nMethods [1]byte
	if _, err := io.ReadFull(conn, nMethods[:]); err != nil {
		return err
	}

	methods := make([]byte, int(nMethods[0]))
	if len(methods) == 0 {
		_, _ = conn.Write([]byte{0x05, 0xff})
		return errors.New("socks5 greeting has no methods")
	}
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	if slices.Contains(methods, 0x00) {
		_, err := conn.Write([]byte{0x05, 0x00})
		return err
	}

	if _, err := conn.Write([]byte{0x05, 0xff}); err != nil {
		return err
	}
	return errors.New("no acceptable socks5 authentication method")
}

// Request represents a parsed SOCKS5 request.
type Request struct {
	Cmd  byte
	Host string
	Addr net.IP
	Port int
}

// ReadRequest reads and parses a SOCKS5 request from conn.
func ReadRequest(conn net.Conn) (Request, error) {
	var request Request
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return request, err
	}
	if header[0] != 0x05 {
		return request, errors.New("invalid socks5 request version")
	}
	if header[2] != 0x00 {
		return request, errors.New("invalid socks5 request reserved field")
	}

	request.Cmd = header[1]
	switch header[3] {
	case 0x01: // IPv4
		var body [6]byte
		if _, err := io.ReadFull(conn, body[:]); err != nil {
			return request, err
		}
		request.Addr = net.IP(bytes.Clone(body[:4]))
		request.Port = int(binary.BigEndian.Uint16(body[4:6]))
	case 0x03: // Domain
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return request, err
		}
		if length[0] == 0 {
			return request, errors.New("empty socks5 domain")
		}
		body := make([]byte, int(length[0])+2)
		if _, err := io.ReadFull(conn, body); err != nil {
			return request, err
		}
		request.Host = string(body[:len(body)-2])
		request.Port = int(binary.BigEndian.Uint16(body[len(body)-2:]))
	case 0x04: // IPv6
		var body [18]byte
		if _, err := io.ReadFull(conn, body[:]); err != nil {
			return request, err
		}
		request.Addr = net.IP(bytes.Clone(body[:16]))
		request.Port = int(binary.BigEndian.Uint16(body[16:18]))
	default:
		return request, ErrAddrTypeNotSupported
	}
	return request, nil
}
