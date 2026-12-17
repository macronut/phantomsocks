//go:build linux && rawsocket

package packet

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// sendRawIPv6HeaderPacket transmits a complete IPv6 packet (including the 40-byte IPv6 header)
// using Linux IPV6_HDRINCL so the caller controls the 20-bit FlowLabel directly.
func sendRawIPv6HeaderPacket(proto int, raddr net.IP, zone string, rawPacket []byte) error {
	r16 := raddr.To16()
	if r16 == nil {
		return fmt.Errorf("invalid IPv6 destination address %v", raddr)
	}

	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, proto)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1); err != nil {
		return fmt.Errorf("set IPV6_HDRINCL: %w", err)
	}

	dst := &unix.SockaddrInet6{
		Addr:   [16]byte(r16),
		ZoneId: resolveIPv6ZoneID(zone),
	}
	for {
		err := unix.Sendto(fd, rawPacket, 0, dst)
		if err == unix.EINTR {
			continue
		}
		return err
	}
}
