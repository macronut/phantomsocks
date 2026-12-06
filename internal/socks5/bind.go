package socks5

import (
	"encoding/binary"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ListenConfig describes a SOCKS5 BIND listener URL.
type ListenConfig struct {
	ProxyHost string
	ProxyPort int
	User      string
	Password  string
	BindIP    net.IP
	BindPort  int
}

// IsUnspecifiedIP reports whether ip is empty or unspecified.
func IsUnspecifiedIP(ip net.IP) bool {
	return len(ip) == 0 || ip.IsUnspecified()
}

// IsListen reports whether listen is a socks:// or socks5:// URL with a host.
func IsListen(listen string) bool {
	u, err := url.Parse(listen)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "socks5", "socks":
		return u.Host != ""
	default:
		return false
	}
}

func parseBindAddr(bind string) (net.IP, int, error) {
	if bind == "" {
		return net.IPv4zero, 0, nil
	}
	if portStr, ok := strings.CutPrefix(bind, ":"); ok {
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, 0, err
		}
		return net.IPv4zero, port, nil
	}
	if !strings.Contains(bind, ":") {
		port, err := strconv.Atoi(bind)
		if err != nil {
			return nil, 0, err
		}
		return net.IPv4zero, port, nil
	}
	host, portStr, err := net.SplitHostPort(bind)
	if err != nil {
		return nil, 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, 0, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, 0, errors.New("invalid bind address")
	}
	return ip, port, nil
}

// ParseListen parses a socks:// or socks5:// BIND listen URL.
func ParseListen(listen string) (*ListenConfig, error) {
	u, err := url.Parse(listen)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "socks5", "socks":
	default:
		return nil, errors.New("not a socks listen URL")
	}
	if u.Host == "" {
		return nil, errors.New("missing proxy host")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	cfg := &ListenConfig{
		ProxyHost: host,
		ProxyPort: port,
	}
	if u.User != nil {
		cfg.User = u.User.Username()
		cfg.Password, _ = u.User.Password()
	}
	cfg.BindIP, cfg.BindPort, err = parseBindAddr(u.Query().Get("bind"))
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

// BindRequest encodes a SOCKS5 BIND request for bindIP and bindPort.
func BindRequest(bindIP net.IP, bindPort int) []byte {
	if bindIP != nil && !IsUnspecifiedIP(bindIP) && bindIP.To4() == nil {
		req := make([]byte, 22)
		req[0], req[1], req[2], req[3] = 0x05, 0x02, 0x00, 0x04
		copy(req[4:20], bindIP.To16())
		binary.BigEndian.PutUint16(req[20:22], uint16(bindPort))
		return req
	}
	req := []byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if bindIP != nil && !IsUnspecifiedIP(bindIP) {
		copy(req[4:8], bindIP.To4())
	}
	binary.BigEndian.PutUint16(req[8:10], uint16(bindPort))
	return req
}

// DialTCPBind opens a SOCKS5 BIND control connection and returns it along with the bound address.
func DialTCPBind(cfg *ListenConfig) (net.Conn, *net.TCPAddr, error) {
	if cfg == nil {
		return nil, nil, errors.New("missing socks listen config")
	}
	switch {
	case cfg.ProxyHost == "":
		return nil, nil, errors.New("missing proxy host")
	case cfg.ProxyPort <= 0:
		return nil, nil, errors.New("invalid proxy port")
	}

	proxyAddr := net.JoinHostPort(cfg.ProxyHost, strconv.Itoa(cfg.ProxyPort))
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return nil, nil, err
	}

	if err = Negotiate(conn, cfg.User, cfg.Password); err != nil {
		conn.Close()
		return nil, nil, err
	}

	if _, err = conn.Write(BindRequest(cfg.BindIP, cfg.BindPort)); err != nil {
		conn.Close()
		return nil, nil, err
	}

	rep, bnd, err := ReadAddrReply(conn)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if rep != RepSucceeded {
		conn.Close()
		return nil, nil, errors.New("socks bind failed")
	}

	if bnd.IP == nil || bnd.IP.IsUnspecified() {
		if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			bnd.IP = ra.IP
		}
	}

	return conn, bnd, nil
}

// WaitBindInbound waits for the second SOCKS5 BIND reply indicating an accepted peer.
func WaitBindInbound(conn net.Conn) (*net.TCPAddr, error) {
	rep, peer, err := ReadAddrReply(conn)
	if err != nil {
		return nil, err
	}
	if rep != RepSucceeded {
		return nil, errors.New("socks bind inbound failed")
	}
	return peer, nil
}
