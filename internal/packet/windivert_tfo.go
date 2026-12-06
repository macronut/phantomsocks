//go:build windows && windivert

package packet

import (
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
)

type winDivertPendingTFO struct {
	dstIP   net.IP
	dstPort uint16
	hint    uint32
	payload []byte
}

var (
	tfoCookies   sync.Map
	tfoPendingMu sync.Mutex
	tfoPending4  [65536]*winDivertPendingTFO
	tfoPending6  [65536]*winDivertPendingTFO
)

func registerPendingTFO(ipv6 bool, srcPort uint16, entry *winDivertPendingTFO) {
	tfoPendingMu.Lock()
	if ipv6 {
		tfoPending6[srcPort] = entry
	} else {
		tfoPending4[srcPort] = entry
	}
	tfoPendingMu.Unlock()
}

func takePendingTFO(ipv6 bool, srcPort uint16, dstIP net.IP, dstPort uint16) *winDivertPendingTFO {
	tfoPendingMu.Lock()
	defer tfoPendingMu.Unlock()

	var slot **winDivertPendingTFO
	if ipv6 {
		slot = &tfoPending6[srcPort]
	} else {
		slot = &tfoPending4[srcPort]
	}
	entry := *slot
	if entry == nil || entry.dstPort != dstPort || !entry.dstIP.Equal(dstIP) {
		return nil
	}
	*slot = nil
	return entry
}

func clearPendingTFO(ipv6 bool, srcPort uint16, entry *winDivertPendingTFO) {
	tfoPendingMu.Lock()
	if ipv6 {
		if tfoPending6[srcPort] == entry {
			tfoPending6[srcPort] = nil
		}
	} else {
		if tfoPending4[srcPort] == entry {
			tfoPending4[srcPort] = nil
		}
	}
	tfoPendingMu.Unlock()
}

func encodeWindowsSockaddr(addr *net.TCPAddr, ipv6 bool) (windows.Sockaddr, error) {
	if !ipv6 {
		sa := &windows.SockaddrInet4{}
		if addr != nil {
			sa.Port = addr.Port
			if addr.IP != nil {
				ip4 := addr.IP.To4()
				if ip4 == nil {
					return nil, fmt.Errorf("expected IPv4 address, got %v", addr.IP)
				}
				copy(sa.Addr[:], ip4)
			}
		}
		return sa, nil
	}

	sa := &windows.SockaddrInet6{}
	if addr != nil {
		sa.Port = addr.Port
		if addr.IP != nil {
			ip16 := addr.IP.To16()
			if ip16 == nil {
				return nil, fmt.Errorf("invalid IPv6 address %v", addr.IP)
			}
			copy(sa.Addr[:], ip16)
		}
		if addr.Zone != "" {
			if iface, err := net.InterfaceByName(addr.Zone); err == nil {
				sa.ZoneId = uint32(iface.Index)
			}
		}
	}
	return sa, nil
}

func wrapWindowsDialError(laddr, raddr *net.TCPAddr, op string, err error) error {
	if errno, ok := err.(windows.Errno); ok {
		err = syscall.Errno(errno)
	}
	return &net.OpError{
		Op:     "dial",
		Net:    "tcp",
		Source: laddr,
		Addr:   raddr,
		Err:    os.NewSyscallError(op, err),
	}
}

// dialWinDivertTFO opens a Windows TCP connection for WinDivert TFO injection:
// it binds to an OS-chosen ephemeral port first, reads the assigned srcPort via getsockname,
// registers the TFO payload keyed by (srcPort, dstIP, dstPort) before calling ConnectEx,
// and hands the connected socket to Go's netpoller via net.FileConn.
func dialWinDivertTFO(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, error) {
	if raddr == nil || raddr.IP == nil {
		return nil, fmt.Errorf("nil remote TCP address")
	}

	ipv6 := raddr.IP.To4() == nil
	family := int32(windows.AF_INET)
	if ipv6 {
		family = windows.AF_INET6
	}

	bindSA, err := encodeWindowsSockaddr(laddr, ipv6)
	if err != nil {
		return nil, err
	}
	remoteSA, err := encodeWindowsSockaddr(raddr, ipv6)
	if err != nil {
		return nil, err
	}

	h, err := windows.WSASocket(
		family,
		windows.SOCK_STREAM,
		windows.IPPROTO_TCP,
		nil, 0,
		windows.WSA_FLAG_OVERLAPPED|windows.WSA_FLAG_NO_HANDLE_INHERIT,
	)
	if err != nil {
		return nil, wrapWindowsDialError(laddr, raddr, "socket", err)
	}
	closeSocket := true
	defer func() {
		if closeSocket {
			_ = windows.Closesocket(h)
		}
	}()

	_ = windows.SetsockoptInt(h, windows.IPPROTO_TCP, windows.TCP_NODELAY, 1)
	if cfg.TCPHint&TCPHintKeepAlive != 0 {
		_ = windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_KEEPALIVE, 1)
	}

	if err := windows.Bind(h, bindSA); err != nil {
		return nil, wrapWindowsDialError(laddr, raddr, "bind", err)
	}

	boundSA, err := windows.Getsockname(h)
	if err != nil {
		return nil, wrapWindowsDialError(laddr, raddr, "getsockname", err)
	}
	var srcPort uint16
	switch sa := boundSA.(type) {
	case *windows.SockaddrInet4:
		srcPort = uint16(sa.Port)
	case *windows.SockaddrInet6:
		srcPort = uint16(sa.Port)
	default:
		return nil, fmt.Errorf("unexpected bound sockaddr type %T", boundSA)
	}

	entry := &winDivertPendingTFO{
		dstIP:   raddr.IP,
		dstPort: uint16(raddr.Port),
		hint:    cfg.TCPHint,
		payload: payload,
	}
	registerPendingTFO(ipv6, srcPort, entry)
	defer clearPendingTFO(ipv6, srcPort, entry)

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, wrapWindowsDialError(laddr, raddr, "CreateEvent", err)
	}
	defer windows.CloseHandle(ev)

	ov := &windows.Overlapped{HEvent: ev}
	var sent uint32
	err = windows.ConnectEx(h, remoteSA, nil, 0, &sent, ov)
	if err == windows.ERROR_IO_PENDING {
		waitMs := uint32(windows.INFINITE)
		if cfg.Timeout > 0 {
			waitMs = uint32(cfg.Timeout)
		}
		waitRes, waitErr := windows.WaitForSingleObject(ev, waitMs)
		if waitErr != nil {
			_ = windows.CancelIoEx(h, ov)
			var done uint32
			_ = windows.GetOverlappedResult(h, ov, &done, true)
			return nil, wrapWindowsDialError(laddr, raddr, "WaitForSingleObject", waitErr)
		}
		if waitRes == uint32(windows.WAIT_TIMEOUT) {
			_ = windows.CancelIoEx(h, ov)
			var done uint32
			_ = windows.GetOverlappedResult(h, ov, &done, true)
			return nil, &net.OpError{
				Op:     "dial",
				Net:    "tcp",
				Source: laddr,
				Addr:   raddr,
				Err:    os.ErrDeadlineExceeded,
			}
		}
		if waitRes != windows.WAIT_OBJECT_0 {
			_ = windows.CancelIoEx(h, ov)
			var done uint32
			_ = windows.GetOverlappedResult(h, ov, &done, true)
			return nil, fmt.Errorf("unexpected ConnectEx wait result %d", waitRes)
		}
		var done uint32
		if err = windows.GetOverlappedResult(h, ov, &done, false); err != nil {
			return nil, wrapWindowsDialError(laddr, raddr, "connectex", err)
		}
	} else if err != nil {
		return nil, wrapWindowsDialError(laddr, raddr, "connectex", err)
	}

	if err := windows.Setsockopt(h, windows.SOL_SOCKET, windows.SO_UPDATE_CONNECT_CONTEXT, nil, 0); err != nil {
		return nil, wrapWindowsDialError(laddr, raddr, "setsockopt", err)
	}

	f := os.NewFile(uintptr(h), "tcp-tfo")
	if f == nil {
		return nil, fmt.Errorf("failed to wrap TFO socket handle %v", h)
	}
	closeSocket = false
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	return conn, nil
}
