//go:build (!windows && pcap) || ((darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && rawsocket)

package packet

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/macronut/phantomsocks/internal/netutil"
)

func encodeUnixBindSockaddr(laddr *net.TCPAddr, ipv6 bool) (unix.Sockaddr, error) {
	if !ipv6 {
		sa := &unix.SockaddrInet4{}
		if laddr != nil {
			sa.Port = laddr.Port
			if laddr.IP != nil {
				ip4 := laddr.IP.To4()
				if ip4 == nil {
					return nil, fmt.Errorf("expected IPv4 local address, got %v", laddr.IP)
				}
				copy(sa.Addr[:], ip4)
			}
		}
		return sa, nil
	}

	sa := &unix.SockaddrInet6{}
	if laddr != nil {
		sa.Port = laddr.Port
		if laddr.IP != nil {
			ip16 := laddr.IP.To16()
			if ip16 == nil {
				return nil, fmt.Errorf("invalid IPv6 local address %v", laddr.IP)
			}
			copy(sa.Addr[:], ip16)
		}
		if laddr.Zone != "" {
			if iface, err := net.InterfaceByName(laddr.Zone); err == nil {
				sa.ZoneId = uint32(iface.Index)
			}
		}
	}
	return sa, nil
}

// dialTCPPreBind binds an ephemeral local port before connect() transmits SYN so callers
// can register an exact (remoteIP, remotePort, localPort) handshake waiter without races.
func dialTCPPreBind(ctx context.Context, laddr, raddr *net.TCPAddr, cfg DialConfig, onBound func(localPort uint16)) (net.Conn, error) {
	ipv6 := raddr.IP.To4() == nil
	network := "tcp4"
	if ipv6 {
		network = "tcp6"
	}

	bindSA, err := encodeUnixBindSockaddr(laddr, ipv6)
	if err != nil {
		return nil, err
	}

	d := net.Dialer{
		Timeout: time.Millisecond * time.Duration(cfg.Timeout),
		Control: func(network, address string, c syscall.RawConn) error {
			var ctrlErr error
			if err := c.Control(func(rawFD uintptr) {
				fd := int(rawFD)
				if cfg.MTU > 0 {
					_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_MAXSEG, int(cfg.MTU))
				}
				if cfg.MaxTTL > 0 {
					if ipv6 {
						_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, int(cfg.MaxTTL))
					} else {
						_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, int(cfg.MaxTTL))
					}
				}
				if cfg.TCPHint&TCPHintKeepAlive != 0 {
					_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1)
				}
				if err := unix.Bind(fd, bindSA); err != nil {
					ctrlErr = err
					return
				}
				boundSA, err := unix.Getsockname(fd)
				if err != nil {
					ctrlErr = err
					return
				}
				var localPort uint16
				switch sa := boundSA.(type) {
				case *unix.SockaddrInet4:
					localPort = uint16(sa.Port)
				case *unix.SockaddrInet6:
					localPort = uint16(sa.Port)
				default:
					ctrlErr = fmt.Errorf("unexpected bound sockaddr type %T", boundSA)
					return
				}
				if onBound != nil {
					onBound(localPort)
				}
			}); err != nil {
				return err
			}
			return ctrlErr
		},
	}

	// Pass a zero local address so net.Dialer does not call bind() a second time.
	return d.DialTCP(ctx, network, netip.AddrPort{}, netutil.TCPAddrPort(raddr))
}
