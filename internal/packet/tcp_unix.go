//go:build unix

package packet

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/macronut/phantomsocks/internal/netutil"
)

func applyUnixTCPSockopts(fd int, isIPv6 bool, ttl, mss int, keepalive bool) {
	if mss > 0 {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_MAXSEG, mss)
	}
	if ttl > 0 {
		if isIPv6 {
			_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
		} else {
			_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
		}
	}
	if keepalive {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1)
	}
}

func dialUnixWithOption(
	laddr, raddr *net.TCPAddr,
	ttl, mss int,
	keepalive bool,
	timeout time.Duration,
	extraControl func(fd int),
) (net.Conn, error) {
	d := net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(rawFD uintptr) {
				fd := int(rawFD)
				applyUnixTCPSockopts(fd, network == "tcp6", ttl, mss, keepalive)
				if extraControl != nil {
					extraControl(fd)
				}
			})
		},
	}

	conn, err := d.DialTCP(context.Background(), "tcp", netutil.TCPAddrPort(laddr), netutil.TCPAddrPort(raddr))
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func sendOOB(rawConn syscall.RawConn, data []byte) error {
	var sendErr error
	if err := rawConn.Write(func(fd uintptr) bool {
		err := unix.Send(int(fd), data, unix.MSG_OOB)
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		sendErr = err
		return true
	}); err != nil {
		return err
	}
	return sendErr
}

func unwrapTCPConn(conn net.Conn) (*net.TCPConn, bool) {
	for conn != nil {
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			return tcpConn, true
		}
		u, ok := conn.(interface{ Unwrap() net.Conn })
		if !ok {
			return nil, false
		}
		conn = u.Unwrap()
	}
	return nil, false
}

// SendWithOption temporarily applies TOS/TTL socket options and sends payload (optionally with MSG_OOB).
func SendWithOption(conn net.Conn, payload, oob []byte, tos, ttl int) error {
	if len(oob) == 0 && tos == 0 && ttl == 0 {
		_, err := conn.Write(payload)
		return err
	}
	tcpConn, ok := unwrapTCPConn(conn)
	if !ok {
		if len(oob) == 0 {
			_, err := conn.Write(payload)
			return err
		}
		return nil
	}
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return err
	}

	var (
		opt, ttlOpt, tosOpt int
		sockErr             error
	)
	if tos != 0 || ttl != 0 {
		if err := rawConn.Control(func(rawFD uintptr) {
			fd := int(rawFD)
			sa, err := unix.Getsockname(fd)
			if err != nil {
				sockErr = err
				return
			}
			switch sa.(type) {
			case *unix.SockaddrInet4:
				opt = unix.IPPROTO_IP
				ttlOpt = unix.IP_TTL
				tosOpt = unix.IP_TOS
			case *unix.SockaddrInet6:
				opt = unix.IPPROTO_IPV6
				ttlOpt = unix.IPV6_UNICAST_HOPS
				tosOpt = unix.IPV6_TCLASS
			default:
				return
			}
			if tos != 0 {
				if err := unix.SetsockoptInt(fd, opt, tosOpt, tos); err != nil {
					sockErr = err
					return
				}
			}
			if ttl != 0 {
				if err := unix.SetsockoptInt(fd, opt, ttlOpt, ttl); err != nil {
					sockErr = err
					return
				}
			}
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return sockErr
		}
	}

	restoreOptions := func() error {
		if opt == 0 || (tos == 0 && ttl == 0) {
			return nil
		}
		var restoreErr error
		if err := rawConn.Control(func(rawFD uintptr) {
			fd := int(rawFD)
			if tos != 0 {
				if err := unix.SetsockoptInt(fd, opt, tosOpt, 0); err != nil {
					restoreErr = err
					return
				}
			}
			if ttl != 0 {
				if err := unix.SetsockoptInt(fd, opt, ttlOpt, 64); err != nil {
					restoreErr = err
					return
				}
			}
		}); err != nil {
			return err
		}
		return restoreErr
	}

	var writeErr error
	if len(oob) > 0 {
		buf := make([]byte, len(payload)+1)
		copy(buf, payload)
		buf[len(payload)] = oob[0]
		writeErr = sendOOB(rawConn, buf)
		if writeErr == nil && len(oob) > 1 {
			writeErr = sendOOB(rawConn, oob[1:2])
		}
	} else {
		_, writeErr = conn.Write(payload)
	}

	restoreErr := restoreOptions()
	if writeErr != nil {
		return writeErr
	}
	return restoreErr
}
