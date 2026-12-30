//go:build (linux && (pcap || rawsocket || bpf)) || ((darwin || freebsd) && rawsocket) || ((darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf)

package packet

import (
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

const ipv6ZoneCacheTTL = 30 * time.Second

type ipv6ZoneCacheEntry struct {
	id      uint32
	expires time.Time
}

var ipv6ZoneIDCache sync.Map // map[string]ipv6ZoneCacheEntry

func resolveIPv6ZoneID(zone string) uint32 {
	if zone == "" {
		return 0
	}
	now := time.Now()
	if cached, ok := ipv6ZoneIDCache.Load(zone); ok {
		entry := cached.(ipv6ZoneCacheEntry)
		if now.Before(entry.expires) {
			return entry.id
		}
	}
	iface, err := net.InterfaceByName(zone)
	if err != nil {
		return 0
	}
	id := uint32(iface.Index)
	ipv6ZoneIDCache.Store(zone, ipv6ZoneCacheEntry{id: id, expires: now.Add(ipv6ZoneCacheTTL)})
	return id
}

func sendRawIPv4Packet(network string, laddr, raddr net.IP, setTTL bool, ttl uint8, payload []byte, count int) error {
	conn, err := net.DialIP(network, &net.IPAddr{IP: laddr}, &net.IPAddr{IP: raddr})
	if err != nil {
		return err
	}
	defer conn.Close()

	if setTTL {
		rawConn, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		var sockErr error
		if err := rawConn.Control(func(rawFD uintptr) {
			sockErr = unix.SetsockoptInt(int(rawFD), unix.IPPROTO_IP, unix.IP_TTL, int(ttl))
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return sockErr
		}
	}

	for range count {
		if _, err = conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func sendRawIPv6Packet(proto int, laddr, raddr net.IP, zone string, setTTL bool, ttl uint8, payload []byte, count int) error {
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

	// Disable auto flow labels before bind/connect so the kernel does not cache a random FlowLabel on the PCB.
	disableIPv6AutoFlowLabel(fd)

	if setTTL {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, int(ttl)); err != nil {
			return err
		}
	}

	zoneID := resolveIPv6ZoneID(zone)
	if laddr != nil && !laddr.IsUnspecified() {
		l16 := laddr.To16()
		if l16 == nil {
			return fmt.Errorf("invalid IPv6 source address %v", laddr)
		}
		if err := unix.Bind(fd, &unix.SockaddrInet6{Addr: [16]byte(l16), ZoneId: zoneID}); err != nil {
			return err
		}
	}
	if err := unix.Connect(fd, &unix.SockaddrInet6{Addr: [16]byte(r16), ZoneId: zoneID}); err != nil {
		return err
	}

	for range count {
		for {
			err := unix.Send(fd, payload, 0)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return err
			}
			break
		}
	}
	return nil
}

func sendRawTCPBytes(ipLayer gopacket.NetworkLayer, rawTCP []byte, setTTL bool, ttl uint8, count int) error {
	switch ip := ipLayer.(type) {
	case *layers.IPv4:
		return sendRawIPv4Packet("ip4:tcp", ip.SrcIP, ip.DstIP, setTTL, ttl, rawTCP, count)
	case *layers.IPv6:
		return sendRawIPv6Packet(unix.IPPROTO_TCP, ip.SrcIP, ip.DstIP, "", setTTL, ttl, rawTCP, count)
	default:
		return nil
	}
}

// sendRawIPTCP sends a serialized TCP segment over a raw IP socket with optional TTL override.
func sendRawIPTCP(
	ipLayer gopacket.NetworkLayer,
	tcpLayer *layers.TCP,
	payload []byte,
	hint uint32,
	ttl uint8,
	options gopacket.SerializeOptions,
	count int,
) error {
	return sendRawIPTCPWithFlow(ipLayer, tcpLayer, payload, hint, ttl, 0, options, count)
}

func sendRawIPTCPWithFlow(
	ipLayer gopacket.NetworkLayer,
	tcpLayer *layers.TCP,
	payload []byte,
	hint uint32,
	ttl uint8,
	flowLabel uint32,
	options gopacket.SerializeOptions,
	count int,
) error {
	if shouldSkipIPv6OnlyFake(ipLayer, hint) {
		return nil
	}
	if ip6, ok := ipLayer.(*layers.IPv6); ok && supportsRawIPv6HeaderSend() && (hint&TCPHintRandFlow != 0 || ip6.FlowLabel != 0) {
		return sendRawIPv6HeaderTCP(ipLayer, tcpLayer, payload, hint, ttl, flowLabel, options, count)
	}
	buffer := getSerializeBuffer()
	defer putSerializeBuffer(buffer)
	tcpLayer.SetNetworkLayerForChecksum(ipLayer)
	if err := gopacket.SerializeLayers(buffer, options, tcpLayer, gopacket.Payload(payload)); err != nil {
		return err
	}
	rawTCP := buffer.Bytes()
	patchBadOptTCP(ipLayer, rawTCP, hint, options.ComputeChecksums)
	if ip6, ok := ipLayer.(*layers.IPv6); ok {
		var extBuf [ipv6DestOptLen + ipv6AHLen]byte
		if extNextHdr, extHdr := AppendIPv6FakeExtHeader(extBuf[:0], hint); len(extHdr) > 0 {
			if pre, err := buffer.PrependBytes(len(extHdr)); err == nil {
				copy(pre, extHdr)
				return sendRawIPv6Packet(int(extNextHdr), ip6.SrcIP, ip6.DstIP, "", hint&TCPHintTTL != 0, ttl, buffer.Bytes(), count)
			}
			rawPayload := make([]byte, len(extHdr)+len(rawTCP))
			copy(rawPayload, extHdr)
			copy(rawPayload[len(extHdr):], rawTCP)
			return sendRawIPv6Packet(int(extNextHdr), ip6.SrcIP, ip6.DstIP, "", hint&TCPHintTTL != 0, ttl, rawPayload, count)
		}
	}
	return sendRawTCPBytes(ipLayer, rawTCP, hint&TCPHintTTL != 0, ttl, count)
}

// sendRawIPUDP sends a serialized UDP datagram over a raw IP socket with optional TTL override.
func sendRawIPUDP(laddr, raddr *net.UDPAddr, payload []byte, ttl uint8) error {
	udpLayer := &layers.UDP{
		SrcPort: layers.UDPPort(laddr.Port),
		DstPort: layers.UDPPort(raddr.Port),
	}

	buffer := getSerializeBuffer()
	defer putSerializeBuffer(buffer)
	options := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	if laddr.IP.To4() != nil {
		ipLayer := &layers.IPv4{
			SrcIP:    laddr.IP,
			DstIP:    raddr.IP,
			TTL:      ttl,
			Protocol: layers.IPProtocolUDP,
		}
		udpLayer.SetNetworkLayerForChecksum(ipLayer)
		if err := gopacket.SerializeLayers(buffer, options, udpLayer, gopacket.Payload(payload)); err != nil {
			return err
		}
		return sendRawIPv4Packet("ip4:udp", laddr.IP, raddr.IP, ttl != 0, ttl, buffer.Bytes(), 1)
	}

	ipLayer := &layers.IPv6{
		SrcIP:      laddr.IP,
		DstIP:      raddr.IP,
		HopLimit:   ttl,
		NextHeader: layers.IPProtocolUDP,
	}
	udpLayer.SetNetworkLayerForChecksum(ipLayer)
	if err := gopacket.SerializeLayers(buffer, options, udpLayer, gopacket.Payload(payload)); err != nil {
		return err
	}
	zone := raddr.Zone
	if zone == "" {
		zone = laddr.Zone
	}
	return sendRawIPv6Packet(unix.IPPROTO_UDP, laddr.IP, raddr.IP, zone, ttl != 0, ttl, buffer.Bytes(), 1)
}
