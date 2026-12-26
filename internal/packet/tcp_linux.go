package packet

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// TCP_ESTABLISHED in Linux <netinet/tcp.h>.
	tcpStateEstablished uint8 = 1

	soOriginalDst     = 80
	ip6tSoOriginalDst = 80
)

// DialWithOption opens a TCP connection on Linux with optional MSS, TFO, TTL, and keep-alive socket options.
func DialWithOption(laddr, raddr *net.TCPAddr, ttl, mss int, tcpFastOpen, keepalive bool, timeout time.Duration) (net.Conn, error) {
	return DialUserspace(laddr, raddr, ttl, mss, tcpFastOpen, keepalive, false, timeout)
}

// DialUserspace opens a TCP connection on Linux for userspace outbounds.
// When randFlow is true on an IPv6 target, IPV6_AUTOFLOWLABEL is disabled before
// connect() so SYN is sent with FlowLabel 0 and payload writes can dynamically
// toggle between 0 and the kernel auto-generated FlowLabel.
func DialUserspace(laddr, raddr *net.TCPAddr, ttl, mss int, tcpFastOpen, keepalive, randFlow bool, timeout time.Duration) (net.Conn, error) {
	disableFlow := randFlow && raddr != nil && raddr.IP != nil && raddr.IP.To4() == nil
	return dialUnixWithOption(laddr, raddr, ttl, mss, keepalive, timeout, func(fd int) {
		if tcpFastOpen {
			// #define TCP_FASTOPEN_CONNECT 30
			_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, 30, 1)
		}
		if disableFlow {
			disableIPv6AutoFlowLabel(fd)
		}
		_ = unix.SetNonblock(fd, true)
	})
}

// SetIPv6AutoFlowLabel toggles Linux IPV6_AUTOFLOWLABEL (0 or 1) on an IPv6 TCP connection.
func SetIPv6AutoFlowLabel(conn net.Conn, enable bool) error {
	tcpConn, ok := unwrapTCPConn(conn)
	if !ok {
		return nil
	}
	if raddr, ok := tcpConn.RemoteAddr().(*net.TCPAddr); !ok || raddr.IP == nil || raddr.IP.To4() != nil {
		return nil
	}
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return err
	}
	val := 0
	if enable {
		val = 1
	}
	var sockErr error
	if err := rawConn.Control(func(rawFD uintptr) {
		sockErr = unix.SetsockoptInt(int(rawFD), unix.IPPROTO_IPV6, unix.IPV6_AUTOFLOWLABEL, val)
	}); err != nil {
		return err
	}
	return sockErr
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

// GetTCPState returns the Linux TCP_INFO state byte for conn without switching conn to blocking mode.
func GetTCPState(conn net.Conn) (uint8, error) {
	tcpConn, ok := unwrapTCPConn(conn)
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

// SendWithFakePayload uses Linux vmsplice/splice with a low TTL to transmit fakePayload before rewriting the shared page to realPayload.
func SendWithFakePayload(conn net.Conn, fakePayload, realPayload []byte, hint uint32, ttl int) error {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok || len(fakePayload) == 0 || len(realPayload) == 0 {
		_, err := conn.Write(realPayload)
		return err
	}
	spliceLen := min(len(fakePayload), len(realPayload))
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

	pageSize := unix.Getpagesize()
	mmapLen := ((spliceLen + pageSize - 1) / pageSize) * pageSize
	mmapBuf, err := unix.Mmap(
		-1, 0, mmapLen,
		unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_PRIVATE|unix.MAP_ANONYMOUS,
	)
	if err != nil {
		return fmt.Errorf("mmap failed: %w", err)
	}
	defer unix.Munmap(mmapBuf)
	copy(mmapBuf, fakePayload[:spliceLen])

	var (
		opt, value int
		origTTL    = 64
		sockErr    error
	)
	if err := rawConn.Control(func(rawFD uintptr) {
		fd := int(rawFD)
		sa, err := syscall.Getsockname(fd)
		if err != nil {
			sockErr = fmt.Errorf("getsockname failed: %w", err)
			return
		}
		switch sa := sa.(type) {
		case *syscall.SockaddrInet4:
			opt = syscall.IPPROTO_IP
			value = syscall.IP_TTL
		case *syscall.SockaddrInet6:
			if netip.AddrFrom16(sa.Addr).Is4In6() {
				opt = syscall.IPPROTO_IP
				value = syscall.IP_TTL
			} else {
				opt = syscall.IPPROTO_IPV6
				value = syscall.IPV6_UNICAST_HOPS
			}
		default:
			sockErr = fmt.Errorf("unsupported sockaddr type %T", sa)
			return
		}

		if hint&TCPHintTTL != 0 {
			if cur, err := unix.GetsockoptInt(fd, opt, value); err == nil && cur > 0 {
				origTTL = cur
			}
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
			if err := unix.SetsockoptInt(int(rawFD), opt, value, origTTL); err != nil {
				restoreErr = fmt.Errorf("set default TTL failed: %w", err)
			}
		}); err != nil {
			return err
		}
		return restoreErr
	}

	iov := unix.Iovec{Base: &mmapBuf[0]}
	iov.SetLen(spliceLen)

	vmspliced, _, errno := unix.Syscall6(unix.SYS_VMSPLICE, uintptr(pipeFds[1]), uintptr(unsafe.Pointer(&iov)), 1, 2, 0, 0)
	if errno != 0 {
		_ = restoreTTL()
		return fmt.Errorf("vmsplice failed: %w", errno)
	}
	if int(vmspliced) != spliceLen {
		_ = restoreTTL()
		return fmt.Errorf("short vmsplice: %d/%d", vmspliced, spliceLen)
	}

	remaining := spliceLen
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
			if n == 0 {
				spliceErr = fmt.Errorf("splice returned 0 bytes with %d remaining", remaining)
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
	copy(mmapBuf, realPayload[:spliceLen])

	if err := restoreTTL(); err != nil {
		return err
	}
	if spliceLen < len(realPayload) {
		_, err = conn.Write(realPayload[spliceLen:])
		return err
	}
	return nil
}
