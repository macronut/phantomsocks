package packet

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/macronut/phantomsocks/internal/netutil"
)

const (
	// TCP_ESTABLISHED in Linux <netinet/tcp.h>.
	tcpStateEstablished uint8 = 1

	soOriginalDst     = 80
	ip6tSoOriginalDst = 80
)

// DialWithOption opens a TCP connection on Linux with optional MSS, TFO, TTL, and keep-alive socket options.
func DialWithOption(laddr, raddr *net.TCPAddr, ttl, mss int, tcpFastOpen, keepalive bool, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				if mss > 0 {
					syscall.SetsockoptInt(int(fd), syscall.SOL_TCP, syscall.TCP_MAXSEG, mss)
				}
				if tcpFastOpen {
					// #define TCP_FASTOPEN_CONNECT 30
					syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, 30, 1)
				}
				if ttl > 0 {
					syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
				}
				if keepalive {
					syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1)
				}

				syscall.SetNonblock(int(fd), true)
			})
		},
	}

	conn, err := d.DialTCP(context.Background(), "tcp", netutil.TCPAddrPort(laddr), netutil.TCPAddrPort(raddr))
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// GetOriginalDST queries SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST for a transparently redirected Linux socket.
func GetOriginalDST(conn *net.TCPConn) (*net.TCPAddr, error) {
	localAddr := conn.LocalAddr()
	localTCPAddr, err := net.ResolveTCPAddr(localAddr.Network(), localAddr.String())
	if err != nil {
		return nil, err
	}

	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}

	var (
		tcpAddr *net.TCPAddr
		sockErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		if localTCPAddr.IP.To4() == nil {
			mtuInfo, err := syscall.GetsockoptIPv6MTUInfo(int(fd), syscall.IPPROTO_IPV6, ip6tSoOriginalDst)
			if err != nil {
				sockErr = err
				return
			}

			raw := mtuInfo.Addr
			var ip net.IP = raw.Addr[:]
			port := int(raw.Port&0xFF)<<8 | int(raw.Port&0xFF00)>>8
			addr := net.TCPAddr{IP: ip, Port: port}
			if !addr.IP.Equal(localTCPAddr.IP) {
				tcpAddr = &addr
			}
			return
		}

		raw, err := syscall.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, soOriginalDst)
		if err != nil {
			sockErr = err
			return
		}

		var ip net.IP = raw.Multiaddr[4:8]
		port := int(raw.Multiaddr[2])<<8 | int(raw.Multiaddr[3])
		addr := net.TCPAddr{IP: ip, Port: port}
		if !addr.IP.Equal(localTCPAddr.IP) {
			tcpAddr = &addr
		}
	}); err != nil {
		return nil, err
	}
	if sockErr != nil {
		return nil, sockErr
	}
	return tcpAddr, nil
}

func sendOOB(rawConn syscall.RawConn, data []byte) error {
	var sendErr error
	if err := rawConn.Write(func(fd uintptr) bool {
		err := syscall.Sendto(int(fd), data, syscall.MSG_OOB, nil)
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
			return false
		}
		sendErr = err
		return true
	}); err != nil {
		return err
	}
	return sendErr
}

// SendWithOption temporarily applies TOS/TTL socket options and sends payload (optionally with MSG_OOB).
func SendWithOption(conn net.Conn, payload, oob []byte, tos, ttl int) error {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		if oob == nil {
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
	if err := rawConn.Control(func(rawFD uintptr) {
		fd := int(rawFD)
		sa, err := syscall.Getsockname(fd)
		if err != nil {
			sockErr = err
			return
		}
		switch sa.(type) {
		case *syscall.SockaddrInet4:
			opt = syscall.IPPROTO_IP
			ttlOpt = syscall.IP_TTL
			tosOpt = syscall.IP_TOS
		case *syscall.SockaddrInet6:
			opt = syscall.IPPROTO_IPV6
			ttlOpt = syscall.IPV6_UNICAST_HOPS
			tosOpt = syscall.IPV6_TCLASS
		}
		if tos != 0 {
			if err := syscall.SetsockoptInt(fd, opt, tosOpt, tos); err != nil {
				sockErr = err
				return
			}
		}
		if ttl != 0 {
			if err := syscall.SetsockoptInt(fd, opt, ttlOpt, ttl); err != nil {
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

	restoreOptions := func() error {
		if tos == 0 && ttl == 0 {
			return nil
		}
		var restoreErr error
		if err := rawConn.Control(func(rawFD uintptr) {
			fd := int(rawFD)
			if tos != 0 {
				if err := syscall.SetsockoptInt(fd, opt, tosOpt, 0); err != nil {
					restoreErr = err
					return
				}
			}
			if ttl != 0 {
				if err := syscall.SetsockoptInt(fd, opt, ttlOpt, 64); err != nil {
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
	if oob != nil {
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

// GetTCPState returns the Linux TCP_INFO state byte for conn without switching conn to blocking mode.
func GetTCPState(conn net.Conn) (uint8, error) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, nil
	}
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return 0, err
	}

	var (
		state   uint8
		sockErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.SOL_TCP, unix.TCP_INFO)
		if err != nil {
			sockErr = err
			return
		}
		state = info.State
	}); err != nil {
		return 0, err
	}
	if sockErr != nil {
		return 0, sockErr
	}
	return state, nil
}

func setsockoptTCPMD5Sig(fd uintptr, s *unix.TCPMD5Sig) error {
	size := unsafe.Sizeof(*s)
	_, _, errno := syscall.Syscall6(
		syscall.SYS_SETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_MD5SIG,
		uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(&size)), 0,
	)
	if errno != 0 {
		return fmt.Errorf("syscall failed. errno=%d", errno)
	}
	return nil
}

// SendWithFakePayload uses Linux vmsplice/splice with a low TTL to transmit fakePayload before rewriting the shared page to realPayload.
func SendWithFakePayload(conn net.Conn, fakePayload, realPayload []byte, hint uint32, ttl int) error {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		_, err := conn.Write(realPayload)
		return err
	}
	fakePayLen := len(fakePayload)
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return err
	}

	var pipeFds [2]int
	if err := unix.Pipe(pipeFds[:]); err != nil {
		return fmt.Errorf("pipe creation failed: %w", err)
	}
	defer unix.Close(pipeFds[0])
	defer unix.Close(pipeFds[1])
	slog.Debug("pipe creation success", "rfd", pipeFds[0], "wfd", pipeFds[1])

	mmapLen := ((fakePayLen-1)/4 + 1) * 4
	mmapBuf, err := unix.Mmap(
		-1, 0, mmapLen,
		unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_PRIVATE|unix.MAP_ANONYMOUS,
	)
	if err != nil {
		return fmt.Errorf("mmap failed: %w", err)
	}
	defer unix.Munmap(mmapBuf)
	copy(mmapBuf, fakePayload)

	var (
		opt, value int
		sockErr    error
	)
	if err := rawConn.Control(func(rawFD uintptr) {
		fd := int(rawFD)
		sa, _ := syscall.Getsockname(fd)
		switch sa.(type) {
		case *syscall.SockaddrInet4:
			opt = syscall.IPPROTO_IP
			value = syscall.IP_TTL
		case *syscall.SockaddrInet6:
			opt = syscall.IPPROTO_IPV6
			value = syscall.IPV6_UNICAST_HOPS
		}

		if hint&TCPHintTTL != 0 {
			if err := unix.SetsockoptInt(fd, opt, value, ttl); err != nil {
				sockErr = fmt.Errorf("set fake TTL failed: %w", err)
			}
		}
	}); err != nil {
		return err
	}
	if sockErr != nil {
		return sockErr
	}

	restoreTTL := func() error {
		if hint&TCPHintTTL == 0 {
			return nil
		}
		var restoreErr error
		if err := rawConn.Control(func(rawFD uintptr) {
			if err := unix.SetsockoptInt(int(rawFD), opt, value, 64); err != nil {
				restoreErr = fmt.Errorf("set default TTL failed: %w", err)
			}
		}); err != nil {
			return err
		}
		return restoreErr
	}

	iov := unix.Iovec{Base: &mmapBuf[0]}
	iov.SetLen(fakePayLen)

	if _, _, errno := unix.Syscall6(unix.SYS_VMSPLICE, uintptr(pipeFds[1]), uintptr(unsafe.Pointer(&iov)), 1, 2, 0, 0); errno != 0 {
		_ = restoreTTL()
		return fmt.Errorf("vmsplice failed: %w", errno)
	}

	remaining := fakePayLen
	for remaining > 0 {
		var spliceErr error
		if err := rawConn.Write(func(fd uintptr) bool {
			n, _, errno := unix.Syscall6(unix.SYS_SPLICE, uintptr(pipeFds[0]), 0, fd, 0, uintptr(remaining), unix.SPLICE_F_NONBLOCK)
			if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
				return false
			}
			if errno != 0 {
				spliceErr = fmt.Errorf("splice failed: %w", errno)
				return true
			}
			remaining -= int(n)
			return true
		}); err != nil {
			_ = restoreTTL()
			return err
		}
		if spliceErr != nil {
			_ = restoreTTL()
			return spliceErr
		}
	}

	time.Sleep(80 * time.Millisecond)
	copy(mmapBuf, realPayload[:fakePayLen])

	return restoreTTL()
}
