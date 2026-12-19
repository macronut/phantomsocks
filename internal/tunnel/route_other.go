//go:build tunnel && (pcap || bpf) && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly && !windows

package tunnel

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
)

func lookupIPv4NextHop(_ *net.Interface, _ netip.Addr) (netip.Addr, error) {
	return netip.Addr{}, fmt.Errorf("pcap IPv4 route lookup unsupported on %s", runtime.GOOS)
}
