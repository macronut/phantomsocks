//go:build darwin

package packet

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/macronut/phantomsocks/internal/netutil"
)

const (
	// TCPS_ESTABLISHED in <netinet/tcp_fsm.h> on Darwin.
	tcpStateEstablished uint8 = 4

	connectResumeOnReadWrite = 0x1
	connectDataIdempotent    = 0x2
	saeAssocIDAny            = 0

	tfoFlagCookieReq         uint32 = 1 << 0
	tfoFlagCookieRcv         uint32 = 1 << 1
	tfoFlagSynLoss           uint32 = 1 << 2
	tfoFlagSynDataSent       uint32 = 1 << 3
	tfoFlagSynDataAcked      uint32 = 1 << 4
	tfoFlagCookieWrong       uint32 = 1 << 9
	tfoFlagNoCookieRcv       uint32 = 1 << 10
	tfoFlagHeuristicsDisable uint32 = 1 << 11
	tfoFlagSendBlackhole     uint32 = 1 << 12

	darwinTFOCookieTTL = 30 * time.Minute
)

// saEndpoints matches struct sa_endpoints in macOS <sys/socket.h> on 64-bit Darwin.
type saEndpoints struct {
	SrcIf      uint32
	_          uint32
	SrcAddr    unsafe.Pointer
	SrcAddrLen uint32
	_          uint32
	DstAddr    unsafe.Pointer
	DstAddrLen uint32
	_          uint32
}

// darwinTCPConnectionInfo matches struct tcp_connection_info in macOS <netinet/tcp.h>
// including the 32-bit TFO bitfield word at offset 52 omitted by x/sys/unix.TCPConnectionInfo.
type darwinTCPConnectionInfo struct {
	State               uint8
	SndWscale           uint8
	RcvWscale           uint8
	_                   uint8
	Options             uint32
	Flags               uint32
	Rto                 uint32
	Maxseg              uint32
	SndSsthresh         uint32
	SndCwnd             uint32
	SndWnd              uint32
	SndSbbytes          uint32
	RcvWnd              uint32
	Rttcur              uint32
	Srtt                uint32
	Rttvar              uint32
	TFOFlags            uint32
	Txpackets           uint64
	Txbytes             uint64
	Txretransmitbytes   uint64
	Rxpackets           uint64
	Rxbytes             uint64
	Rxoutoforderbytes   uint64
	Txretransmitpackets uint64
}

var (
	libc_connectx_trampoline_addr uintptr

	// darwinTFOCache records destination IPs whose kernel TFO cookie has been primed and verified.
	darwinTFOCache sync.Map
)

//go:cgo_import_dynamic libc_connectx connectx "/usr/lib/libSystem.B.dylib"

//go:linkname syscall_syscall9 syscall.syscall9
func syscall_syscall9(fn, a1, a2, a3, a4, a5, a6, a7, a8, a9 uintptr) (r1, r2 uintptr, err syscall.Errno)

func connectx(fd int, endpoints *saEndpoints, assocID uint32, flags uint32) error {
	_, _, errno := syscall_syscall9(
		libc_connectx_trampoline_addr,
		uintptr(fd),
		uintptr(unsafe.Pointer(endpoints)),
		uintptr(assocID),
		uintptr(flags),
		0, 0, 0, 0, 0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func getsockoptDarwinTCPConnectionInfo(fd int) (darwinTCPConnectionInfo, error) {
	var info darwinTCPConnectionInfo
	size := uint32(unsafe.Sizeof(info))
	_, _, errno := syscall.Syscall6(
		unix.SYS_GETSOCKOPT,
		uintptr(fd),
		uintptr(unix.IPPROTO_TCP),
		uintptr(unix.TCP_CONNECTION_INFO),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Pointer(&size)),
		0,
	)
	if errno != 0 {
		return darwinTCPConnectionInfo{}, errno
	}
	return info, nil
}

func hasPrimedDarwinTFO(dstIP string) bool {
	if exp, ok := darwinTFOCache.Load(dstIP); ok {
		if time.Now().Before(exp.(time.Time)) {
			return true
		}
		darwinTFOCache.Delete(dstIP)
	}
	return false
}

func markPrimedDarwinTFO(dstIP string) {
	darwinTFOCache.Store(dstIP, time.Now().Add(darwinTFOCookieTTL))
}

type darwinSockaddr struct {
	family int
	raw4   unix.RawSockaddrInet4
	raw6   unix.RawSockaddrInet6
}

func (s *darwinSockaddr) init(addr *net.TCPAddr) error {
	if addr == nil || addr.IP == nil {
		return fmt.Errorf("nil TCP address")
	}
	if ip4 := addr.IP.To4(); ip4 != nil {
		s.family = unix.AF_INET
		s.raw4.Len = unix.SizeofSockaddrInet4
		s.raw4.Family = unix.AF_INET
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], uint16(addr.Port))
		s.raw4.Port = *(*uint16)(unsafe.Pointer(&p[0]))
		copy(s.raw4.Addr[:], ip4)
		return nil
	}
	ip16 := addr.IP.To16()
	if ip16 == nil {
		return fmt.Errorf("invalid IP address %v", addr.IP)
	}
	s.family = unix.AF_INET6
	s.raw6.Len = unix.SizeofSockaddrInet6
	s.raw6.Family = unix.AF_INET6
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(addr.Port))
	s.raw6.Port = *(*uint16)(unsafe.Pointer(&p[0]))
	copy(s.raw6.Addr[:], ip16)
	if addr.Zone != "" {
		if iface, err := net.InterfaceByName(addr.Zone); err == nil {
			s.raw6.Scope_id = uint32(iface.Index)
		}
	}
	return nil
}

func (s *darwinSockaddr) ptrAndLen(pinner *runtime.Pinner) (unsafe.Pointer, uint32) {
	if s.family == unix.AF_INET6 {
		pinner.Pin(&s.raw6)
		return unsafe.Pointer(&s.raw6), unix.SizeofSockaddrInet6
	}
	pinner.Pin(&s.raw4)
	return unsafe.Pointer(&s.raw4), unix.SizeofSockaddrInet4
}

func buildDarwinEndpoints(pinner *runtime.Pinner, laddr, raddr *net.TCPAddr) (family int, endpoints saEndpoints, err error) {
	dst := new(darwinSockaddr)
	if err := dst.init(raddr); err != nil {
		return 0, saEndpoints{}, err
	}
	dstPtr, dstLen := dst.ptrAndLen(pinner)
	endpoints = saEndpoints{
		DstAddr:    dstPtr,
		DstAddrLen: dstLen,
	}
	if laddr != nil && laddr.IP != nil {
		src := new(darwinSockaddr)
		if err := src.init(laddr); err != nil {
			return 0, saEndpoints{}, err
		}
		srcPtr, srcLen := src.ptrAndLen(pinner)
		endpoints.SrcAddr = srcPtr
		endpoints.SrcAddrLen = srcLen
	}
	return dst.family, endpoints, nil
}

func openDarwinTCPSocket(family, ttl, mss int, keepalive bool) (int, error) {
	fd, err := unix.Socket(family, unix.SOCK_STREAM, unix.IPPROTO_TCP)
	if err != nil {
		return -1, err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return -1, err
	}
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
	if mss > 0 {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_MAXSEG, mss)
	}
	if ttl > 0 {
		if family == unix.AF_INET6 {
			_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
		} else {
			_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
		}
	}
	if keepalive {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1)
	}
	return fd, nil
}

func waitDarwinConnect(fd int, timeout time.Duration) error {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	pfds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	for {
		waitMs := -1
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
			}
			waitMs = max(int(rem.Milliseconds()), 1)
		}
		n, err := unix.Poll(pfds, waitMs)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
		}
		soErr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		if err != nil {
			return err
		}
		if soErr != 0 {
			return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connectx", syscall.Errno(soErr))}
		}
		return nil
	}
}

// primeDarwinTFOCookie performs a 0-byte connectx(CONNECT_DATA_IDEMPOTENT) handshake so XNU sends
// a TFO cookie-request SYN without leaking any application payload, then verifies via
// TCP_CONNECTION_INFO that the peer actually returned a TFO cookie.
func primeDarwinTFOCookie(laddr, raddr *net.TCPAddr, ttl, mss int, keepalive bool, timeout time.Duration) error {
	var pinner runtime.Pinner
	defer pinner.Unpin()

	family, endpoints, err := buildDarwinEndpoints(&pinner, laddr, raddr)
	if err != nil {
		return err
	}

	fd, err := openDarwinTCPSocket(family, ttl, mss, keepalive)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	err = connectx(fd, &endpoints, saeAssocIDAny, connectDataIdempotent)
	if err != nil && err != unix.EINPROGRESS {
		return &net.OpError{Op: "dial", Net: "tcp", Source: laddr, Addr: raddr, Err: os.NewSyscallError("connectx", err)}
	}
	if err == unix.EINPROGRESS {
		if err = waitDarwinConnect(fd, timeout); err != nil {
			return err
		}
	}

	info, err := getsockoptDarwinTCPConnectionInfo(fd)
	if err != nil {
		return err
	}
	if info.TFOFlags&(tfoFlagHeuristicsDisable|tfoFlagSendBlackhole) != 0 {
		return ErrFastOpenFailed
	}
	if info.TFOFlags&(tfoFlagCookieRcv|tfoFlagSynDataSent) == 0 {
		return ErrFastOpenFailed
	}

	markPrimedDarwinTFO(raddr.IP.String())
	return nil
}

// darwinTFOConn wraps a deferred-connectx *net.TCPConn so RemoteAddr stays populated before SYN is sent
// and stale/rejected TFO cookies are evicted from darwinTFOCache once the handshake completes.
type darwinTFOConn struct {
	*net.TCPConn
	raddr   *net.TCPAddr
	dstIP   string
	checked atomic.Bool
}

func (c *darwinTFOConn) RemoteAddr() net.Addr {
	if addr := c.TCPConn.RemoteAddr(); addr != nil {
		return addr
	}
	return c.raddr
}

func (c *darwinTFOConn) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	if c.checked.CompareAndSwap(false, true) {
		c.verifyTFOState()
	}
	return n, err
}

func (c *darwinTFOConn) verifyTFOState() {
	rawConn, err := c.TCPConn.SyscallConn()
	if err != nil {
		return
	}
	var (
		info    darwinTCPConnectionInfo
		sockErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		info, sockErr = getsockoptDarwinTCPConnectionInfo(int(fd))
	}); err != nil || sockErr != nil {
		return
	}

	if info.TFOFlags&(tfoFlagCookieWrong|tfoFlagNoCookieRcv|tfoFlagSynLoss|tfoFlagHeuristicsDisable|tfoFlagSendBlackhole) != 0 ||
		(info.State >= tcpStateEstablished && info.TFOFlags&tfoFlagSynDataSent == 0) {
		darwinTFOCache.Delete(c.dstIP)
		return
	}
	if info.TFOFlags&tfoFlagCookieRcv != 0 {
		markPrimedDarwinTFO(c.dstIP)
	}
}

func dialDarwinFastOpen(laddr, raddr *net.TCPAddr, ttl, mss int, keepalive bool, timeout time.Duration) (net.Conn, error) {
	dstIP := raddr.IP.String()
	if !hasPrimedDarwinTFO(dstIP) {
		if err := primeDarwinTFOCookie(laddr, raddr, ttl, mss, keepalive, timeout); err != nil {
			return nil, err
		}
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()

	family, endpoints, err := buildDarwinEndpoints(&pinner, laddr, raddr)
	if err != nil {
		return nil, err
	}

	fd, err := openDarwinTCPSocket(family, ttl, mss, keepalive)
	if err != nil {
		return nil, err
	}

	err = connectx(fd, &endpoints, saeAssocIDAny, connectDataIdempotent|connectResumeOnReadWrite)
	if err != nil && err != unix.EINPROGRESS {
		unix.Close(fd)
		return nil, &net.OpError{Op: "dial", Net: "tcp", Source: laddr, Addr: raddr, Err: os.NewSyscallError("connectx", err)}
	}

	f := os.NewFile(uintptr(fd), "tcp-tfo")
	if f == nil {
		unix.Close(fd)
		return nil, fmt.Errorf("failed to wrap TFO socket fd %d", fd)
	}
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("expected *net.TCPConn from FileConn, got %T", conn)
	}

	return &darwinTFOConn{
		TCPConn: tcpConn,
		raddr:   raddr,
		dstIP:   dstIP,
	}, nil
}

// DialWithOption opens a TCP connection on macOS with optional MSS, forced TFO (connectx + TCP_CONNECTION_INFO), TTL, and keep-alive.
func DialWithOption(laddr, raddr *net.TCPAddr, ttl, mss int, tcpFastOpen, keepalive bool, timeout time.Duration) (net.Conn, error) {
	if tcpFastOpen {
		return dialDarwinFastOpen(laddr, raddr, ttl, mss, keepalive, timeout)
	}

	d := net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(rawFD uintptr) {
				fd := int(rawFD)
				if mss > 0 {
					_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_MAXSEG, mss)
				}
				if ttl > 0 {
					if raddr != nil && raddr.IP.To4() == nil {
						_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
					} else {
						_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
					}
				}
				if keepalive {
					_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1)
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

// GetOriginalDST returns the local TCP address of conn on macOS.
func GetOriginalDST(conn *net.TCPConn) (*net.TCPAddr, error) {
	localAddr := conn.LocalAddr()
	localTCPAddr, err := net.ResolveTCPAddr(localAddr.Network(), localAddr.String())
	if err != nil {
		return nil, err
	}
	return localTCPAddr, nil
}

// SendWithOption writes payload directly when oob is nil; OOB/TOS/TTL options are no-ops on macOS.
func SendWithOption(conn net.Conn, payload, oob []byte, tos, ttl int) error {
	if oob == nil {
		_, err := conn.Write(payload)
		return err
	}
	return nil
}

// SendWithFakePayload is a no-op on macOS.
func SendWithFakePayload(conn net.Conn, fakePayload, realPayload []byte, hint uint32, ttl int) error {
	return nil
}

// GetTCPState returns the Darwin TCP_CONNECTION_INFO state byte for conn without switching conn to blocking mode.
func GetTCPState(conn net.Conn) (uint8, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return 0, nil
	}
	rawConn, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}

	var (
		state   uint8
		sockErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		info, err := getsockoptDarwinTCPConnectionInfo(int(fd))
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
