//go:build tunnel && darwin && (rawsocket || bpf)

package tunnel

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func bindRawSocketDevice(fd int, device string) error {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return fmt.Errorf("lookup device %s: %w", device, err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index); err != nil {
		return fmt.Errorf("bind protocol 41 to device %s: %w", device, err)
	}
	return nil
}
