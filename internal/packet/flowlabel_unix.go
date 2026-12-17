//go:build linux || darwin || freebsd

package packet

import "golang.org/x/sys/unix"

// disableIPv6AutoFlowLabel disables kernel-generated IPv6 flow labels on fd so
// connected TCP sockets and raw IPv6 sockets share a consistent zero FlowLabel.
func disableIPv6AutoFlowLabel(fd int) {
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_AUTOFLOWLABEL, 0)
}
