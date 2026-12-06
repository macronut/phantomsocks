//go:build pcap

package packet

import (
	"net"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func sendPacket(packet gopacket.Packet) error {
	switch link := packet.LinkLayer().(type) {
	case *layers.Ethernet:
		return pcapHandle.WritePacketData(packet.Data())
	default:
		payload := link.LayerPayload()

		var (
			sa     syscall.Sockaddr
			lsa    syscall.Sockaddr
			domain int
		)

		switch ip := packet.NetworkLayer().(type) {
		case *layers.IPv4:
			var addr [4]byte
			copy(addr[:4], ip.DstIP.To4()[:4])
			sa = &syscall.SockaddrInet4{Addr: addr}
			var laddr [4]byte
			copy(laddr[:4], ip.SrcIP.To4()[:4])
			lsa = &syscall.SockaddrInet4{Addr: laddr}
			domain = syscall.AF_INET
			if payload[8] == 32 {
				return nil
			}
			payload[8] = 32
		case *layers.IPv6:
			var addr [16]byte
			copy(addr[:16], ip.DstIP[:16])
			sa = &syscall.SockaddrInet6{Addr: addr}
			var laddr [16]byte
			copy(laddr[:16], ip.SrcIP[:16])
			lsa = &syscall.SockaddrInet6{Addr: laddr}
			domain = syscall.AF_INET6
			if payload[7] == 32 {
				return nil
			}
			payload[7] = 32
		}

		rawFD, err := syscall.Socket(domain, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
		if err != nil {
			syscall.Close(rawFD)
			return err
		}
		if err = syscall.Bind(rawFD, lsa); err != nil {
			syscall.Close(rawFD)
			return err
		}

		if err = syscall.Sendto(rawFD, payload, 0, sa); err != nil {
			syscall.Close(rawFD)
			return err
		}
		syscall.Close(rawFD)
	}

	return nil
}

func (pcapBackend) ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	if connInfo.Link != nil {
		return pcapWriteEthernetPacket(connInfo, payload, hint, ttl, count)
	}

	tcpLayer := buildModifiedTCP(connInfo, hint, false)
	payload, options := applyTCPHints(tcpLayer, payload, hint)
	return sendRawIPTCP(connInfo.IP, tcpLayer, payload, hint, ttl, options, count)
}

func (pcapBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	timeout := time.Millisecond * time.Duration(cfg.Timeout)

	AddConn(raddr.String(), cfg.TCPHint)

	conn, err := DialWithOption(
		laddr, raddr,
		int(cfg.MaxTTL), int(cfg.MTU),
		cfg.TCPHint&TCPHintTFO != 0, cfg.TCPHint&TCPHintKeepAlive != 0,
		timeout,
	)
	if err != nil {
		DelConn(raddr.String())
		return nil, nil, err
	}

	connInfo := waitForPcapConnInfo(raddr, conn.LocalAddr().(*net.TCPAddr))

	if payload != nil || cfg.MaxTTL != 0 {
		if connInfo == nil {
			conn.Close()
			return nil, nil, nil
		}
		rawConn, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			conn.Close()
			return nil, nil, err
		}
		isIPv6 := raddr.IP.To4() == nil
		ttlVal := 64
		if cfg.MaxTTL != 0 {
			ttlVal = int(cfg.MaxTTL)
		}
		var sockErr error
		if err = rawConn.Control(func(rawFD uintptr) {
			fd := int(rawFD)
			if isIPv6 {
				if sockErr = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, 0); sockErr != nil {
					return
				}
				sockErr = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttlVal)
			} else {
				if sockErr = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TOS, 0); sockErr != nil {
					return
				}
				sockErr = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, ttlVal)
			}
		}); err != nil {
			conn.Close()
			return nil, nil, err
		}
		if sockErr != nil {
			conn.Close()
			return nil, nil, sockErr
		}
	}

	return conn, connInfo, nil
}
