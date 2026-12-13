//go:build windows && (pcap || windivert)

package packet

import (
	"context"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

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

func cancelWindowsConnectEx(h windows.Handle, ov *windows.Overlapped) {
	_ = windows.CancelIoEx(h, ov)
	var done uint32
	_ = windows.GetOverlappedResult(h, ov, &done, true)
}

// dialTCPPreBind opens a Windows TCP connection via WSASocket + Bind + Getsockname + ConnectEx,
// invoking onBound(localPort) before ConnectEx transmits the initial SYN packet.
// Cancelling ctx aborts a pending ConnectEx immediately via CancelIoEx.
func dialTCPPreBind(ctx context.Context, laddr, raddr *net.TCPAddr, cfg DialConfig, onBound func(localPort uint16)) (net.Conn, error) {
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
	if cfg.MaxTTL > 0 {
		if ipv6 {
			_ = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, int(cfg.MaxTTL))
		} else {
			_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_TTL, int(cfg.MaxTTL))
		}
	}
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

	if onBound != nil {
		onBound(srcPort)
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, wrapWindowsDialError(laddr, raddr, "CreateEvent", err)
	}
	defer windows.CloseHandle(ev)

	var abortEv windows.Handle
	if ctx != nil && ctx.Done() != nil {
		abortEv, err = windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			return nil, wrapWindowsDialError(laddr, raddr, "CreateEvent", err)
		}

		stopCh := make(chan struct{})
		doneCh := make(chan struct{})
		defer func() {
			close(stopCh)
			<-doneCh
			_ = windows.CloseHandle(abortEv)
		}()
		go func() {
			defer close(doneCh)
			select {
			case <-ctx.Done():
				_ = windows.SetEvent(abortEv)
			case <-stopCh:
			}
		}()
	}

	ov := &windows.Overlapped{HEvent: ev}
	var sent uint32
	err = windows.ConnectEx(h, remoteSA, nil, 0, &sent, ov)
	if err == windows.ERROR_IO_PENDING {
		waitMs := uint32(windows.INFINITE)
		if cfg.Timeout > 0 {
			waitMs = uint32(cfg.Timeout)
		}
		var (
			waitRes uint32
			waitErr error
		)
		if abortEv != 0 {
			waitRes, waitErr = windows.WaitForMultipleObjects([]windows.Handle{ev, abortEv}, false, waitMs)
		} else {
			waitRes, waitErr = windows.WaitForSingleObject(ev, waitMs)
		}
		if waitErr != nil {
			cancelWindowsConnectEx(h, ov)
			return nil, wrapWindowsDialError(laddr, raddr, "WaitForMultipleObjects", waitErr)
		}
		if abortEv != 0 && waitRes == uint32(windows.WAIT_OBJECT_0)+1 {
			cancelWindowsConnectEx(h, ov)
			return nil, &net.OpError{
				Op:     "dial",
				Net:    "tcp",
				Source: laddr,
				Addr:   raddr,
				Err:    ctx.Err(),
			}
		}
		if waitRes == uint32(windows.WAIT_TIMEOUT) {
			cancelWindowsConnectEx(h, ov)
			return nil, &net.OpError{
				Op:     "dial",
				Net:    "tcp",
				Source: laddr,
				Addr:   raddr,
				Err:    os.ErrDeadlineExceeded,
			}
		}
		if waitRes != windows.WAIT_OBJECT_0 {
			cancelWindowsConnectEx(h, ov)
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

	f := os.NewFile(uintptr(h), "tcp-prebind")
	if f == nil {
		return nil, fmt.Errorf("failed to wrap socket handle %v", h)
	}
	closeSocket = false
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	return conn, nil
}
