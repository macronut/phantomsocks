//go:build (linux && (pcap || rawsocket)) || ((darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && rawsocket)

package packet

import (
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

func sendRawTCPBytes(ipLayer gopacket.NetworkLayer, rawTCP []byte, setTTL bool, ttl uint8, count int) error {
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

	if setTTL {
		rawConn, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		var sockErr error
		if err := rawConn.Control(func(rawFD uintptr) {
			fd := int(rawFD)
			if network == "ip6:tcp" {
				sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, int(ttl))
			} else {
				sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, int(ttl))
			}
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return sockErr
		}
	}

	for range count {
		if _, err = conn.Write(rawTCP); err != nil {
			return err
		}
	}

	return nil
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
	buffer := gopacket.NewSerializeBuffer()
	tcpLayer.SetNetworkLayerForChecksum(ipLayer)
	if err := gopacket.SerializeLayers(buffer, options, tcpLayer, gopacket.Payload(payload)); err != nil {
		return err
	}
	return sendRawTCPBytes(ipLayer, buffer.Bytes(), hint&TCPHintTTL != 0, ttl, count)
}

// sendRawIPUDP sends a serialized UDP datagram over a raw IP socket with optional TTL override.
func sendRawIPUDP(laddr, raddr *net.UDPAddr, payload []byte, ttl uint8) error {
	udpLayer := &layers.UDP{
		SrcPort: layers.UDPPort(laddr.Port),
		DstPort: layers.UDPPort(raddr.Port),
	}

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	var network string
	if laddr.IP.To4() != nil {
		ipLayer := &layers.IPv4{
			SrcIP:    laddr.IP,
			DstIP:    raddr.IP,
			TTL:      ttl,
			Protocol: layers.IPProtocolUDP,
		}
		network = "ip4:udp"

		udpLayer.SetNetworkLayerForChecksum(ipLayer)
		if err := gopacket.SerializeLayers(buffer, options, udpLayer, gopacket.Payload(payload)); err != nil {
			return err
		}
	} else {
		ipLayer := &layers.IPv6{
			SrcIP:      laddr.IP,
			DstIP:      raddr.IP,
			HopLimit:   ttl,
			NextHeader: layers.IPProtocolUDP,
		}
		network = "ip6:udp"

		udpLayer.SetNetworkLayerForChecksum(ipLayer)
		if err := gopacket.SerializeLayers(buffer, options, udpLayer, gopacket.Payload(payload)); err != nil {
			return err
		}
	}

	conn, err := net.DialIP(network,
		&net.IPAddr{IP: laddr.IP},
		&net.IPAddr{IP: raddr.IP},
	)
	if err != nil {
		return err
	}
	defer conn.Close()

	if ttl != 0 {
		rawConn, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		var sockErr error
		if err := rawConn.Control(func(rawFD uintptr) {
			fd := int(rawFD)
			if network == "ip6:udp" {
				sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, int(ttl))
			} else {
				sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, int(ttl))
			}
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return sockErr
		}
	}

	_, err = conn.Write(buffer.Bytes())
	return err
}
