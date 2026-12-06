//go:build linux && (pcap || rawsocket)

package packet

import (
	"net"
	"syscall"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// sendRawIPTCP sends a serialized TCP segment over a Linux raw IP socket with optional TTL override.
func sendRawIPTCP(
	ipLayer gopacket.NetworkLayer,
	tcpLayer *layers.TCP,
	payload []byte,
	hint uint32,
	ttl uint8,
	options gopacket.SerializeOptions,
	count int,
) error {
	var (
		network string
		laddr   net.IPAddr
		raddr   net.IPAddr
	)
	switch ip := ipLayer.(type) {
	case *layers.IPv4:
		laddr = net.IPAddr{IP: ip.SrcIP}
		raddr = net.IPAddr{IP: ip.DstIP}
		network = "ip4:tcp"
	case *layers.IPv6:
		laddr = net.IPAddr{IP: ip.SrcIP}
		raddr = net.IPAddr{IP: ip.DstIP}
		network = "ip6:tcp"
	default:
		return nil
	}

	conn, err := net.DialIP(network, &laddr, &raddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	if hint&TCPHintTTL != 0 {
		rawConn, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		var sockErr error
		if err := rawConn.Control(func(rawFD uintptr) {
			fd := int(rawFD)
			if network == "ip6:tcp" {
				sockErr = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, int(ttl))
			} else {
				sockErr = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, int(ttl))
			}
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return sockErr
		}
	}

	buffer := gopacket.NewSerializeBuffer()
	tcpLayer.SetNetworkLayerForChecksum(ipLayer)
	gopacket.SerializeLayers(buffer, options, tcpLayer, gopacket.Payload(payload))
	outgoingPacket := buffer.Bytes()
	for i := 0; i < count; i++ {
		if _, err = conn.Write(outgoingPacket); err != nil {
			return err
		}
	}

	return nil
}
