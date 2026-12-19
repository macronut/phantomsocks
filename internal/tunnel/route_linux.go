//go:build tunnel && (pcap || bpf) && linux

package tunnel

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func lookupIPv4NextHop(iface *net.Interface, dst netip.Addr) (netip.Addr, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}, err
	}
	defer f.Close()

	dstRaw := binary.BigEndian.Uint32(dst.AsSlice())
	bestMaskBits := -1
	var bestGW netip.Addr

	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		return netip.Addr{}, fmt.Errorf("empty /proc/net/route")
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 || fields[0] != iface.Name {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		destLE, err1 := strconv.ParseUint(fields[1], 16, 32)
		gwLE, err2 := strconv.ParseUint(fields[2], 16, 32)
		maskLE, err3 := strconv.ParseUint(fields[7], 16, 32)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}

		var destBytes, gwBytes, maskBytes [4]byte
		binary.LittleEndian.PutUint32(destBytes[:], uint32(destLE))
		binary.LittleEndian.PutUint32(gwBytes[:], uint32(gwLE))
		binary.LittleEndian.PutUint32(maskBytes[:], uint32(maskLE))

		maskBE := binary.BigEndian.Uint32(maskBytes[:])
		destBE := binary.BigEndian.Uint32(destBytes[:])
		if dstRaw&maskBE != destBE&maskBE {
			continue
		}
		ones := bits.OnesCount32(maskBE)
		if ones > bestMaskBits {
			bestMaskBits = ones
			gw := netip.AddrFrom4(gwBytes)
			if flags&0x2 != 0 && !gw.IsUnspecified() { // RTF_GATEWAY
				bestGW = gw
			} else {
				bestGW = dst
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return netip.Addr{}, err
	}
	if bestMaskBits < 0 || !bestGW.IsValid() {
		return netip.Addr{}, fmt.Errorf("no IPv4 route to %s on %s", dst, iface.Name)
	}
	return bestGW, nil
}
