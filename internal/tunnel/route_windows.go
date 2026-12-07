//go:build tunnel && pcap && windows

package tunnel

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

type mibIPForwardRow2 struct {
	Luid                                               uint64
	Index                                              uint32
	Prefix                                             [28]byte
	PrefixLength                                       byte
	_                                                  [3]byte
	NextHop                                            [28]byte
	SitePrefixLength                                   byte
	_                                                  [3]byte
	ValidLifetime, PreferredLifetime, Metric, Protocol uint32
	Loopback, Autoconfigure, Publish, Immortal         byte
	Age, Origin                                        uint32
}

var procGetBestRoute2 = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestRoute2")

func lookupIPv4NextHop(iface *net.Interface, dst netip.Addr) (netip.Addr, error) {
	var address, bestSource [28]byte
	binary.NativeEndian.PutUint16(address[:2], uint16(windows.AF_INET))
	copy(address[4:8], dst.AsSlice())

	var row mibIPForwardRow2
	r, _, _ := procGetBestRoute2.Call(
		0,
		uintptr(uint32(iface.Index)),
		0,
		uintptr(unsafe.Pointer(&address)),
		0,
		uintptr(unsafe.Pointer(&row)),
		uintptr(unsafe.Pointer(&bestSource)),
	)
	if r != 0 {
		return netip.Addr{}, windows.Errno(r)
	}
	if row.Index != uint32(iface.Index) || row.Loopback != 0 || binary.NativeEndian.Uint16(row.NextHop[:2]) != uint16(windows.AF_INET) {
		return netip.Addr{}, fmt.Errorf("route to %s is not an external IPv4 route on %s", dst, iface.Name)
	}
	next := netip.AddrFrom4([4]byte(row.NextHop[4:8]))
	if next.IsUnspecified() {
		next = dst
	}
	return next, nil
}
