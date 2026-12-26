package tproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

var zoneNameCache sync.Map // map[uint32]string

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

func readFromTProxyUDP(conn *net.UDPConn, b, oob []byte) (int, netip.AddrPort, netip.AddrPort, error) {
	n, oobn, flags, addr, err := conn.ReadMsgUDPAddrPort(b, oob)
	if err != nil {
		return 0, netip.AddrPort{}, netip.AddrPort{}, err
	}
	if flags&unix.MSG_TRUNC != 0 {
		return 0, netip.AddrPort{}, netip.AddrPort{}, errors.New("udp datagram truncated")
	}

	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return 0, netip.AddrPort{}, netip.AddrPort{}, err
	}

	dst, err := parseOrigDst(msgs)
	if err != nil {
		return 0, netip.AddrPort{}, netip.AddrPort{}, err
	}
	return n, addr, dst, nil
}

func parseOrigDst(msgs []unix.SocketControlMessage) (netip.AddrPort, error) {
	for _, msg := range msgs {
		sa, err := unix.ParseOrigDstAddr(&msg)
		if err != nil {
			continue
		}
		switch addr := sa.(type) {
		case *unix.SockaddrInet4:
			return netip.AddrPortFrom(netip.AddrFrom4(addr.Addr), uint16(addr.Port)), nil
		case *unix.SockaddrInet6:
			ip6 := netip.AddrFrom16(addr.Addr)
			if addr.ZoneId != 0 {
				ip6 = ip6.WithZone(zoneName(addr.ZoneId))
			}
			return netip.AddrPortFrom(ip6, uint16(addr.Port)), nil
		}
	}
	return netip.AddrPort{}, errors.New("no original destination")
}

func zoneName(zoneID uint32) string {
	if zoneID == 0 {
		return ""
	}
	if cached, ok := zoneNameCache.Load(zoneID); ok {
		return cached.(string)
	}
	if iface, err := net.InterfaceByIndex(int(zoneID)); err == nil {
		zoneNameCache.Store(zoneID, iface.Name)
		return iface.Name
	}
	return strconv.FormatUint(uint64(zoneID), 10)
}

func dialTProxyUDP(laddr *net.UDPAddr) (*net.UDPConn, error) {
	if laddr == nil || laddr.IP == nil {
		return nil, errors.New("missing UDP address")
	}
	if laddr.Port < 0 || laddr.Port > 65535 {
		return nil, fmt.Errorf("invalid UDP port %d", laddr.Port)
	}
	network := "udp6"
	isV4 := laddr.IP.To4() != nil
	if isV4 {
		network = "udp4"
	}
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var ctlErr error
			if err := c.Control(func(fd uintptr) {
				if ctlErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); ctlErr != nil {
					return
				}
				if isV4 {
					ctlErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
				} else {
					ctlErr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
				}
			}); err != nil {
				return err
			}
			return ctlErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), network, laddr.String())
	if err != nil {
		return nil, err
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("unexpected UDP connection type %T", pc)
	}
	return udpConn, nil
}
