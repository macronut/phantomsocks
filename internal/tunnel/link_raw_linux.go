//go:build tunnel && linux && rawsocket

package tunnel

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func openRawSocketFD() (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, ipv4Protocol)
	if err != nil {
		return -1, fmt.Errorf("open IPv4 protocol 41 raw socket (requires CAP_NET_RAW): %w", err)
	}
	return fd, nil
}

func configureRawSocket(fd int, device string) error {
	if device != "" {
		if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device); err != nil {
			return fmt.Errorf("bind protocol 41 to device %s: %w", device, err)
		}
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT); err != nil {
		return fmt.Errorf("configure protocol 41 MTU discovery: %w", err)
	}
	return nil
}

func normalizeRawRead([]byte) {}
