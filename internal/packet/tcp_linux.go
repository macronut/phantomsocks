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
	file, err := conn.File()
	if err != nil {
		return nil, err
	}
	defer file.Close()

	localAddr := conn.LocalAddr()
	localTCPAddr, err := net.ResolveTCPAddr(localAddr.Network(), localAddr.String())
	if err != nil {
		return nil, err
	}

	if localTCPAddr.IP.To4() == nil {
		mtuInfo, err := syscall.GetsockoptIPv6MTUInfo(int(file.Fd()), syscall.IPPROTO_IPV6, ip6tSoOriginalDst)
		if err != nil {
			return nil, err
		}

		raw := mtuInfo.Addr
		var ip net.IP = raw.Addr[:]
		port := int(raw.Port&0xFF)<<8 | int(raw.Port&0xFF00)>>8
		tcpAddr := net.TCPAddr{IP: ip, Port: port}

		if tcpAddr.IP.Equal(localTCPAddr.IP) {
			return nil, nil
		}
		return &tcpAddr, nil
	}

	raw, err := syscall.GetsockoptIPv6Mreq(int(file.Fd()), syscall.IPPROTO_IP, soOriginalDst)
	if err != nil {
		return nil, err
	}

	var ip net.IP = raw.Multiaddr[4:8]
	port := int(raw.Multiaddr[2])<<8 | int(raw.Multiaddr[3])
	tcpAddr := net.TCPAddr{IP: ip, Port: port}

	if tcpAddr.IP.Equal(localTCPAddr.IP) {
		return nil, nil
	}
	return &tcpAddr, nil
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
	f, err := tcpConn.File()
	if err != nil {
		return err
	}
	defer f.Close()
	fd := int(f.Fd())

	sa, err := syscall.Getsockname(fd)
	var opt, ttlOpt, tosOpt int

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

	if err == nil && tos != 0 {
		err = syscall.SetsockoptInt(fd, opt, tosOpt, tos)
	}
	if err == nil && ttl != 0 {
		err = syscall.SetsockoptInt(fd, opt, ttlOpt, ttl)
	}
	if err != nil {
		return err
	}

	syscall.SetNonblock(fd, false)

	if oob != nil {
		buf := make([]byte, len(payload)+1)
		copy(buf, payload)
		buf[len(payload)] = oob[0]
		err = syscall.Sendto(fd, buf, syscall.MSG_OOB, nil)
		if len(oob) > 1 {
			err = syscall.Sendto(fd, oob[1:2], syscall.MSG_OOB, nil)
		}
	} else {
		_, err = conn.Write(payload)
	}

	syscall.SetNonblock(fd, true)

	if err == nil && tos != 0 {
		err = syscall.SetsockoptInt(fd, opt, tosOpt, 0)
	}
	if err == nil && ttl != 0 {
		err = syscall.SetsockoptInt(fd, opt, ttlOpt, 64)
	}

	return err
}

// GetTCPState returns the Linux TCP_INFO state byte for conn.
func GetTCPState(conn net.Conn) (uint8, error) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, nil
	}
	f, err := tcpConn.File()
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fd := f.Fd()

	var tcpInfo syscall.TCPInfo
	size := unsafe.Sizeof(tcpInfo)
	_, _, errno := syscall.Syscall6(
		syscall.SYS_GETSOCKOPT, fd, syscall.SOL_TCP, syscall.TCP_INFO,
		uintptr(unsafe.Pointer(&tcpInfo)), uintptr(unsafe.Pointer(&size)), 0,
	)
	if errno != 0 {
		return 0, fmt.Errorf("syscall failed. errno=%d", errno)
	}
	return tcpInfo.State, nil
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
	f, err := tcpConn.File()
	if err != nil {
		return err
	}
	defer f.Close()
	fd := f.Fd()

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

	sa, _ := syscall.Getsockname(int(fd))
	var opt, value int

	switch sa.(type) {
	case *syscall.SockaddrInet4:
		opt = syscall.IPPROTO_IP
		value = syscall.IP_TTL
	case *syscall.SockaddrInet6:
		opt = syscall.IPPROTO_IPV6
		value = syscall.IPV6_UNICAST_HOPS
	}

	if hint&TCPHintTTL != 0 {
		if err := unix.SetsockoptInt(int(fd), opt, value, ttl); err != nil {
			return fmt.Errorf("set fake TTL failed: %w", err)
		}
	}

	iov := unix.Iovec{Base: &mmapBuf[0]}
	iov.SetLen(fakePayLen)

	if _, _, errno := unix.Syscall6(unix.SYS_VMSPLICE, uintptr(pipeFds[1]), uintptr(unsafe.Pointer(&iov)), 1, 2, 0, 0); errno != 0 {
		return fmt.Errorf("vmsplice failed: %w", errno)
	}
	if _, _, errno := unix.Syscall6(unix.SYS_SPLICE, uintptr(pipeFds[0]), 0, fd, 0, uintptr(fakePayLen), 0); errno != 0 {
		return fmt.Errorf("splice failed: %w", errno)
	}

	time.Sleep(80 * time.Millisecond)
	copy(mmapBuf, realPayload[:fakePayLen])

	if hint&TCPHintTTL != 0 {
		if err := unix.SetsockoptInt(int(fd), opt, value, 64); err != nil {
			return fmt.Errorf("set default TTL failed: %w", err)
		}
	}

	return nil
}
