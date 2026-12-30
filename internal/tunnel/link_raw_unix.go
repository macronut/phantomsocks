//go:build tunnel && (darwin || freebsd) && rawsocket

package tunnel

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

func openRawSocketFD() (int, error) {
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, ipv4Protocol)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return -1, fmt.Errorf("open IPv4 protocol 41 raw socket (requires root): %w", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("set protocol 41 socket non-blocking: %w", err)
	}
	return fd, nil
}

func configureRawSocket(fd int, device string) error {
	if device != "" {
		return bindRawSocketDevice(fd, device)
	}
	return nil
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

func normalizeRawRead(packet []byte) {
	normalizeRawIPv4Header(packet, runtime.GOOS)
}
