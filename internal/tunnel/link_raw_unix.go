//go:build tunnel && (((darwin || freebsd) && rawsocket) || ((darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf))

package tunnel

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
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
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, ipv4Protocol)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("open IPv4 protocol 41 raw socket (requires root): %w", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("set protocol 41 socket non-blocking: %w", err)
	}

	file := os.NewFile(uintptr(fd), "protocol-41")
	ok := false
	defer func() {
		if !ok {
			_ = file.Close()
		}
	}()

	if device != "" {
		if err := bindRawSocketDevice(fd, device); err != nil {
			return nil, err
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

// normalizeRawIPv4Header converts BSD rip_input host-order ip_len/ip_off headers
// (used unconditionally on Darwin and on older BSD kernels) back to wire format.
func normalizeRawIPv4Header(packet []byte, goos string) {
	if len(packet) < ipv4Header || packet[0]>>4 != 4 {
		return
	}
	headerSize := int(packet[0]&0x0f) * 4
	if headerSize < ipv4Header || headerSize > len(packet) {
		return
	}

	hostPayloadLen := int(binary.NativeEndian.Uint16(packet[2:4]))
	netTotalLen := int(binary.BigEndian.Uint16(packet[2:4]))

	if goos == "darwin" || goos == "ios" || (netTotalLen != len(packet) && hostPayloadLen+headerSize == len(packet)) {
		totalLen := min(headerSize+hostPayloadLen, 0xffff)
		binary.BigEndian.PutUint16(packet[2:4], uint16(totalLen))
		binary.BigEndian.PutUint16(packet[6:8], binary.NativeEndian.Uint16(packet[6:8]))
	}
}

func (l *rawLink) ReadPacket(buf []byte) (int, error) {
	n, err := l.file.Read(buf)
	if n > 0 {
		normalizeRawIPv4Header(buf[:n], runtime.GOOS)
	}
	return n, err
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

	n, err := l.file.Write(packet[ipv4Header:])
	if err != nil {
		return err
	}
	if n != len(packet)-ipv4Header {
		return io.ErrShortWrite
	}
	return nil
}

func (l *rawLink) Close() error {
	return l.file.Close()
}
