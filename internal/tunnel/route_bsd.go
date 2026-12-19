//go:build tunnel && (pcap || bpf) && (darwin || freebsd || openbsd || netbsd || dragonfly)

package tunnel

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

func bsdRouteIPv4(addr route.Addr) (netip.Addr, bool) {
	a, ok := addr.(*route.Inet4Addr)
	if !ok {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4(a.IP), true
}

func bsdRouteMaskBits(addr route.Addr) (int, bool) {
	if addr == nil {
		return 0, true
	}
	ip, ok := bsdRouteIPv4(addr)
	if !ok {
		return 0, false
	}
	ones, total := net.IPMask(ip.AsSlice()).Size()
	return ones, total == 32
}

func lookupIPv4NextHop(iface *net.Interface, dst netip.Addr) (netip.Addr, error) {
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return netip.Addr{}, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return netip.Addr{}, err
	}

	bestBits := -1
	denied := false
	var next netip.Addr

	for _, message := range messages {
		m, ok := message.(*route.RouteMessage)
		if !ok || m.Err != nil || m.Index != iface.Index || m.Flags&syscall.RTF_UP == 0 || len(m.Addrs) <= syscall.RTAX_NETMASK {
			continue
		}
		dest, ok := bsdRouteIPv4(m.Addrs[syscall.RTAX_DST])
		if !ok {
			continue
		}
		maskBits := 32
		if m.Flags&syscall.RTF_HOST == 0 {
			maskBits, ok = bsdRouteMaskBits(m.Addrs[syscall.RTAX_NETMASK])
			if !ok {
				continue
			}
		}
		prefix := netip.PrefixFrom(dest, maskBits).Masked()
		if !prefix.Contains(dst) || maskBits < bestBits {
			continue
		}
		if m.Flags&(syscall.RTF_BLACKHOLE|syscall.RTF_REJECT) != 0 {
			bestBits, denied, next = maskBits, true, netip.Addr{}
			continue
		}
		hop := dst
		if m.Flags&syscall.RTF_GATEWAY != 0 {
			if len(m.Addrs) <= syscall.RTAX_GATEWAY {
				continue
			}
			gw, ok := bsdRouteIPv4(m.Addrs[syscall.RTAX_GATEWAY])
			if !ok {
				continue
			}
			hop = gw
		}
		bestBits, denied, next = maskBits, false, hop
	}
	if denied || !next.IsValid() {
		return netip.Addr{}, fmt.Errorf("no IPv4 route to %s on %s", dst, iface.Name)
	}
	return next, nil
}
