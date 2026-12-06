package tproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func listenTProxyUDP(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
	listenConfig := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var err error
			if ctlErr := c.Control(func(fd uintptr) {
				sa, saErr := unix.Getsockname(int(fd))
				if saErr != nil {
					err = saErr
					return
				}
				switch sa.(type) {
				case *unix.SockaddrInet4:
					if err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err == nil {
						err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
					}
				case *unix.SockaddrInet6:
					if err = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err == nil {
						err = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1)
					}
				default:
					err = errors.New("unsupported UDP socket family")
				}
			}); ctlErr != nil {
				return ctlErr
			}
			return err
		},
	}

	pc, err := listenConfig.ListenPacket(context.Background(), network, laddr.String())
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("unexpected UDP listener type %T", pc)
	}
	return conn, nil
}

func readFromTProxyUDP(conn *net.UDPConn, b []byte) (int, *net.UDPAddr, *net.UDPAddr, error) {
	oob := make([]byte, 1024)
	n, oobn, flags, addr, err := conn.ReadMsgUDP(b, oob)
	if err != nil {
		return 0, nil, nil, err
	}
	if flags&unix.MSG_TRUNC != 0 {
		return 0, nil, nil, errors.New("udp datagram truncated")
	}

	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return 0, nil, nil, err
	}

	dst, err := parseOrigDst(msgs)
	if err != nil {
		return 0, nil, nil, err
	}
	return n, addr, dst, nil
}

func parseOrigDst(msgs []unix.SocketControlMessage) (*net.UDPAddr, error) {
	for _, msg := range msgs {
		sa, err := unix.ParseOrigDstAddr(&msg)
		if err != nil {
			continue
		}
		switch addr := sa.(type) {
		case *unix.SockaddrInet4:
			return &net.UDPAddr{IP: net.IP(addr.Addr[:]), Port: addr.Port}, nil
		case *unix.SockaddrInet6:
			return &net.UDPAddr{
				IP:   net.IP(addr.Addr[:]),
				Port: addr.Port,
				Zone: zoneName(addr.ZoneId),
			}, nil
		}
	}
	return nil, errors.New("no original destination")
}

func zoneName(zoneID uint32) string {
	if zoneID == 0 {
		return ""
	}
	if iface, err := net.InterfaceByIndex(int(zoneID)); err == nil {
		return iface.Name
	}
	return strconv.FormatUint(uint64(zoneID), 10)
}

func dialTProxyUDP(laddr *net.UDPAddr) (*net.UDPConn, error) {
	lsock, err := udpSockaddr(laddr)
	if err != nil {
		return nil, err
	}

	af := unix.AF_INET6
	if laddr.IP.To4() != nil {
		af = unix.AF_INET
	}

	fd, err := unix.Socket(af, unix.SOCK_DGRAM, 0)
	if err != nil {
		return nil, err
	}

	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if af == unix.AF_INET6 {
		err = unix.SetsockoptInt(fd, unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
	} else {
		err = unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_TRANSPARENT, 1)
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}

	if err = unix.Bind(fd, lsock); err != nil {
		unix.Close(fd)
		return nil, err
	}

	f := os.NewFile(uintptr(fd), fmt.Sprintf("net-udp-bind-%s", laddr.String()))
	defer f.Close()

	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}

	udpConn, ok := c.(*net.UDPConn)
	if !ok {
		c.Close()
		return nil, fmt.Errorf("unexpected UDP connection type %T", c)
	}
	return udpConn, nil
}

func udpSockaddr(addr *net.UDPAddr) (unix.Sockaddr, error) {
	if addr == nil || addr.IP == nil {
		return nil, errors.New("missing UDP address")
	}
	if addr.Port < 0 || addr.Port > 65535 {
		return nil, fmt.Errorf("invalid UDP port %d", addr.Port)
	}
	if ip4 := addr.IP.To4(); ip4 != nil {
		var a [4]byte
		copy(a[:], ip4)
		return &unix.SockaddrInet4{Addr: a, Port: addr.Port}, nil
	}

	var a [16]byte
	ip6 := addr.IP.To16()
	if ip6 == nil {
		return nil, fmt.Errorf("invalid UDP IP address %q", addr.IP)
	}
	copy(a[:], ip6)
	sa := &unix.SockaddrInet6{Addr: a, Port: addr.Port}
	if addr.Zone != "" {
		zone, err := strconv.ParseUint(addr.Zone, 10, 32)
		if err != nil {
			iface, ifaceErr := net.InterfaceByName(addr.Zone)
			if ifaceErr != nil {
				return nil, fmt.Errorf("resolve IPv6 zone %q: %w", addr.Zone, ifaceErr)
			}
			zone = uint64(iface.Index)
		}
		sa.ZoneId = uint32(zone)
	}
	return sa, nil
}
