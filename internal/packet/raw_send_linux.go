//go:build linux && (rawsocket || pcap || bpf)

package packet

import (
	"fmt"
	"net"
	"runtime"
	"sync"
	"syscall"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

var (
	rawIPv6HdrInclMu  sync.Mutex
	rawIPv6HdrInclFDs = make(map[int]int)
)

func getRawIPv6HdrInclFD(proto int) (int, error) {
	rawIPv6HdrInclMu.Lock()
	defer rawIPv6HdrInclMu.Unlock()
	if fd, ok := rawIPv6HdrInclFDs[proto]; ok {
		return fd, nil
	}

	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, proto)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return -1, err
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("set IPV6_HDRINCL: %w", err)
	}
	// Attach a reject-all BPF filter so this send-only raw socket never clones
	// or queues inbound host IPv6 packets into its receive buffer.
	dropAll := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 0}}
	_ = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len:    uint16(len(dropAll)),
		Filter: &dropAll[0],
	})
	runtime.KeepAlive(dropAll)
	rawIPv6HdrInclFDs[proto] = fd
	return fd, nil
}

// sendRawIPv6HeaderPacket transmits a complete IPv6 packet (including the 40-byte IPv6 header)
// using Linux IPV6_HDRINCL so the caller controls the 20-bit FlowLabel directly.
func sendRawIPv6HeaderPacket(proto int, raddr net.IP, zone string, rawPacket []byte) error {
	r16 := raddr.To16()
	if r16 == nil {
		return fmt.Errorf("invalid IPv6 destination address %v", raddr)
	}

	fd, err := getRawIPv6HdrInclFD(proto)
	if err != nil {
		return err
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

func supportsRawIPv6HeaderSend() bool { return true }

func sendRawIPv6HeaderTCP(
	ipLayer gopacket.NetworkLayer,
	tcpLayer *layers.TCP,
	payload []byte,
	hint uint32,
	ttl uint8,
	flowLabel uint32,
	options gopacket.SerializeOptions,
	count int,
) error {
	ip6, ok := ipLayer.(*layers.IPv6)
	if !ok {
		return nil
	}
	raw := serializePacketLayersWithFlow(nil, ipLayer, tcpLayer, payload, hint, ttl, flowLabel, options)
	if len(raw) < 40 {
		return fmt.Errorf("short serialized IPv6 packet (%d bytes)", len(raw))
	}
	proto := int(raw[6])
	for range count {
		if err := sendRawIPv6HeaderPacket(proto, ip6.DstIP, "", raw); err != nil {
			return err
		}
	}
	return nil
}
