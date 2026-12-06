package netutil

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// TCPAddrPort converts addr to an unmapped netip.AddrPort, returning the zero value when addr is nil.
func TCPAddrPort(addr *net.TCPAddr) netip.AddrPort {
	if addr == nil {
		return netip.AddrPort{}
	}
	ap := addr.AddrPort()
	if ap.Addr().Is4In6() {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return ap
}

func validOptionalPort(port string) bool {
	if port == "" {
		return true
	}
	if port[0] != ':' {
		return false
	}
	for _, b := range port[1:] {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}

// SplitHostPort splits an optional host:port string, stripping IPv6 brackets.
func SplitHostPort(hostport string) (host string, port int) {
	var err error
	host = hostport

	colon := strings.LastIndexByte(host, ':')
	if colon != -1 && validOptionalPort(host[colon:]) {
		port, err = strconv.Atoi(host[colon+1:])
		if err != nil {
			port = 0
		}
		host = host[:colon]
	}

	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}

	return host, port
}

// IsIPv6 reports whether addr starts with an IPv6 bracket.
func IsIPv6(addr string) bool {
	return addr[0] == '['
}

// GetLocalTCPAddr returns a local IPv4 or IPv6 TCPAddr bound to the named interface.
func GetLocalTCPAddr(name string, ipv6 bool) (*net.TCPAddr, error) {
	if name == "" {
		return nil, nil
	}

	inf, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, _ := inf.Addrs()

	if ipv6 {
		var addr6 *net.TCPAddr
		for _, addr := range addrs {
			localAddr, ok := addr.(*net.IPNet)
			if !ok || len(localAddr.IP) != 16 {
				continue
			}
			if localAddr.IP[0] != 0 && !localAddr.IP.IsLinkLocalUnicast() {
				ip := make([]byte, 16)
				copy(ip[:16], localAddr.IP)
				addr6 = &net.TCPAddr{IP: ip}
				if ip[0]&0x30 == 0x20 {
					return addr6, nil
				}
			}
		}
		return addr6, nil
	}

	for _, addr := range addrs {
		localAddr, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		if ip4 := localAddr.IP.To4(); ip4 != nil {
			ip := make([]byte, 4)
			copy(ip[:4], ip4)
			return &net.TCPAddr{IP: ip}, nil
		}
	}

	return nil, nil
}

// GetAddressFromInterface returns a host string for the named network interface.
func GetAddressFromInterface(iface string, ipv6 bool) (string, error) {
	inf, err := net.InterfaceByName(iface)
	if err != nil {
		return "", err
	}

	var addr string
	addrs, _ := inf.Addrs()
	for _, a := range addrs {
		bindAddr, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ipv6 {
			if bindAddr.IP.To4() == nil && !bindAddr.IP.IsLinkLocalUnicast() {
				addr = "[" + bindAddr.IP.String() + "]"
			}
		} else if bindAddr.IP.To4() != nil {
			addr = bindAddr.IP.String()
		}
	}

	return addr, nil
}

// ListenUDP binds a UDP listener on address, supporting an optional "@iface" suffix.
func ListenUDP(address string) (*net.UDPConn, error) {
	addr, iface, hasIface := strings.Cut(address, "@")
	ipv6 := addr[0] == '['

	if hasIface {
		inf, err := net.InterfaceByName(iface)
		if err != nil {
			return nil, err
		}
		addrs, _ := inf.Addrs()

		for _, a := range addrs {
			bindAddr, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ipv6 {
				if bindAddr.IP.To4() == nil && !bindAddr.IP.IsLinkLocalUnicast() {
					port := addr[strings.Index(addr, "]:"):]
					addr = "[" + bindAddr.IP.String() + port
					continue
				}
			} else if bindAddr.IP.To4() != nil {
				port := addr[strings.IndexByte(addr, ':'):]
				addr = bindAddr.IP.String() + port
				continue
			}
		}
	}

	serverAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}

	if ipv6 {
		return net.ListenUDP("udp6", serverAddr)
	}
	return net.ListenUDP("udp", serverAddr)
}

// DialUDP dials a UDP address, supporting an optional "@iface" suffix.
func DialUDP(address string) (net.Conn, error) {
	if addr, iface, hasIface := strings.Cut(address, "@"); hasIface {
		localStr, err := GetAddressFromInterface(iface, IsIPv6(addr))
		if err != nil {
			return nil, err
		}
		laddr, err := net.ResolveUDPAddr("udp", localStr+":0")
		if err != nil {
			return nil, err
		}
		raddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return nil, err
		}
		return net.DialUDP("udp", laddr, raddr)
	}
	return net.Dial("udp", address)
}

// DialTCP dials a TCP address, optionally binding to device.
func DialTCP(address, device string) (net.Conn, error) {
	if device == "" {
		return net.Dial("tcp", address)
	}
	localStr, err := GetAddressFromInterface(device, IsIPv6(address))
	if err != nil {
		return nil, err
	}
	laddr, err := net.ResolveTCPAddr("tcp", localStr+":0")
	if err != nil {
		return nil, err
	}
	raddr, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		return nil, err
	}
	return net.DialTCP("tcp", laddr, raddr)
}
