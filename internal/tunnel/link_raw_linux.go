//go:build tunnel && linux && rawsocket

package tunnel

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func linkBackendSupported() bool { return true }

type rawLink struct {
	file      *os.File
	conn      syscall.RawConn
	tos       int
	connected bool
}

func openProtocol41Link(local, peer netip.Addr, device string) (PacketLink, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, ipv4Protocol)
	if err != nil {
		return nil, fmt.Errorf("open IPv4 protocol 41 raw socket (requires CAP_NET_RAW): %w", err)
	}
	file := os.NewFile(uintptr(fd), "protocol-41")
	ok := false
	defer func() {
		if !ok {
			_ = file.Close()
		}
	}()

	if device != "" {
		if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device); err != nil {
			return nil, fmt.Errorf("bind protocol 41 to device %s: %w", device, err)
		}
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: local.As4()}); err != nil {
		return nil, fmt.Errorf("bind protocol 41 to %s: %w", local, err)
	}
	if peer.IsValid() {
		if err := unix.Connect(fd, &unix.SockaddrInet4{Addr: peer.As4()}); err != nil {
			return nil, fmt.Errorf("connect protocol 41 to %s: %w", peer, err)
		}
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT); err != nil {
		return nil, fmt.Errorf("configure protocol 41 MTU discovery: %w", err)
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	ok = true
	return &rawLink{
		file:      file,
		conn:      conn,
		tos:       -1,
		connected: peer.IsValid(),
	}, nil
}

func (l *rawLink) ReadPacket(buf []byte) (int, error) {
	return l.file.Read(buf)
}

func (l *rawLink) WritePacket(packet []byte) error {
	if len(packet) < ipv4Header {
		return fmt.Errorf("short outer IPv4 packet: %d bytes", len(packet))
	}
	tos := int(packet[1])
	if tos != l.tos {
		var optErr error
		if err := l.conn.Control(func(fd uintptr) {
			optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, tos)
		}); err != nil {
			return err
		}
		if optErr != nil {
			return optErr
		}
		l.tos = tos
	}

	if !l.connected {
		dst := [4]byte(packet[16:20])
		var sendErr error
		err := l.conn.Write(func(fd uintptr) bool {
			for {
				sendErr = unix.Sendto(int(fd), packet[ipv4Header:], 0, &unix.SockaddrInet4{Addr: dst})
				if sendErr == unix.EINTR {
					continue
				}
				return sendErr != unix.EAGAIN && sendErr != unix.EWOULDBLOCK
			}
		})
		if err != nil {
			return err
		}
		return sendErr
	}

	// Connected raw socket: kernel builds outer IPv4 header and fragments if needed.
	n, err := l.file.Write(packet[ipv4Header:])
	if err == nil && n != len(packet)-ipv4Header {
		return io.ErrShortWrite
	}
	return err
}

func (l *rawLink) Close() error {
	return l.file.Close()
}
