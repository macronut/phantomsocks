//go:build windows && windivert

package packet

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"strconv"

	"github.com/macronut/godivert"

	"github.com/macronut/phantomsocks/internal/dns"
)

// Redirect transparently redirects matching outbound Windows TCP traffic to toPort via WinDivert.
func (winDivertBackend) Redirect(dst string, toPort int, forward bool) {
	if dst == "" {
		return
	}

	targetIP := net.ParseIP(dst).To4()
	if targetIP == nil {
		return
	}

	var dstFilter string
	if targetIP[2] == 0 && targetIP[3] == 0 {
		dstFilter = fmt.Sprintf("ip.DstAddr>=%d.%d.0.0 and ip.DstAddr<%d.%d.255.255 and tcp", targetIP[0], targetIP[1], targetIP[0], targetIP[1])
	} else {
		dstFilter = fmt.Sprintf("ip.DstAddr=%s and tcp", dst)
	}

	slog.Debug("winDivert filter", "filter", dstFilter)

	filter := fmt.Sprintf("(outbound and %s) or (ip.SrcAddr>127.255.0.0 and ip.SrcAddr<127.255.255.255 and tcp.SrcPort=%s)", dstFilter, strconv.Itoa(toPort))

	winDivertLock.Lock()
	winDivertLocal, err := godivert.WinDivertOpen(filter, 0, 0, 0)
	winDivertLock.Unlock()
	if err != nil {
		slog.Error("winDivert open failed", "filter", filter, "err", err)
		return
	}
	defer winDivertLocal.Close()

	if forward {
		winDivertLock.Lock()
		forwardFilter := fmt.Sprintf("(%s) and (ip.SrcAddr>192.168.137.0 and ip.SrcAddr<192.168.137.255)", dstFilter)
		winDivertForward, err := godivert.WinDivertOpen(forwardFilter, 1, 0, 0)
		winDivertLock.Unlock()
		if err != nil {
			slog.Error("winDivert open forward failed", "filter", forwardFilter, "err", err)
			return
		}

		go func() {
			defer winDivertForward.Close()

			for {
				packet, err := winDivertForward.Recv()
				if err != nil {
					slog.Error("winDivert error", "err", err)
					continue
				}

				srcIP := packet.SrcIP().To4()
				dstIP := packet.DstIP().To4()
				dstPort, _ := packet.DstPort()

				packet.SetSrcIP(net.IPv4(127, srcIP[3], byte(dstPort>>8), byte(dstPort&0xFF)))
				packet.SetDstIP(net.IPv4(127, 255, dstIP[2], dstIP[3]))
				packet.SetDstPort(uint16(toPort))

				packet.CalcNewChecksum(winDivertLocal)
				winDivertLocal.Send(packet)
			}
		}()
	}

	var localIP net.IP
	for {
		packet, err := winDivertLocal.Recv()
		if err != nil {
			slog.Error("winDivert error", "err", err)
			continue
		}

		srcIP := packet.SrcIP().To4()
		dstIP := packet.DstIP().To4()
		dstPort, _ := packet.DstPort()

		if srcIP[0] == 127 && dstIP[0] == 127 {
			packet.SetSrcIP(net.IPv4(targetIP[0], targetIP[1], srcIP[2], srcIP[3]))
			packet.SetSrcPort(uint16(dstIP[2])<<8 | uint16(dstIP[3]))
			if dstIP[1] > 1 {
				packet.SetDstIP(net.IPv4(192, 168, 137, dstIP[1]))
			} else if forward {
				packet.SetDstIP(localIP)
			}
		} else {
			localIP = srcIP.To16()
			packet.SetSrcIP(net.IPv4(127, 0, byte(dstPort>>8), byte(dstPort&0xFF)))
			packet.SetDstIP(net.IPv4(127, 255, dstIP[2], dstIP[3]))
			packet.SetDstPort(uint16(toPort))
		}

		packet.CalcNewChecksum(winDivertLocal)
		winDivertLocal.Send(packet)
	}
}

// RedirectDNS intercepts outbound UDP port 53 traffic on Windows via WinDivert,
// delegating query rewriting to handle.
func (winDivertBackend) RedirectDNS(handle func(qname string, request []byte) ([]byte, bool)) {
	winDivertLock.Lock()
	winDivertDNS, err := godivert.NewWinDivertHandle("outbound and udp.DstPort=53")
	winDivertLock.Unlock()
	if err != nil {
		slog.Error("winDivert DNS open failed", "err", err)
		return
	}
	defer winDivertDNS.Close()

	rawBuf := make([]byte, 1500)
	for {
		packet, err := winDivertDNS.Recv()
		if err != nil {
			slog.Error("winDivert error", "err", err)
			continue
		}
		ipv6 := packet.Raw[0]>>4 == 6

		var ipHeadLen int
		if ipv6 {
			ipHeadLen = 40
		} else {
			ipHeadLen = int(packet.Raw[0]&0xF) * 4
		}
		const udpHeadLen = 8
		request := packet.Raw[ipHeadLen+udpHeadLen:]

		qname, _, _ := dns.GetQName(request)
		if qname == "" {
			slog.Warn("DNS malformed query")
			continue
		}

		if response, ok := handle(qname, request); ok {
			udpSize := len(response) + 8

			var packetSize int
			if ipv6 {
				copy(rawBuf, []byte{96, 12, 19, 68, 0, 98, 17, 128})
				packetSize = 40 + udpSize
				binary.BigEndian.PutUint16(rawBuf[4:], uint16(udpSize))
				copy(rawBuf[8:], packet.Raw[24:40])
				copy(rawBuf[24:], packet.Raw[8:24])
				copy(rawBuf[ipHeadLen:], packet.Raw[ipHeadLen+2:ipHeadLen+4])
				copy(rawBuf[ipHeadLen+2:], packet.Raw[ipHeadLen:ipHeadLen+2])
			} else {
				copy(rawBuf, []byte{69, 0, 1, 32, 141, 152, 64, 0, 64, 17, 150, 46})
				packetSize = 20 + udpSize
				binary.BigEndian.PutUint16(rawBuf[2:], uint16(packetSize))
				copy(rawBuf[12:], packet.Raw[16:20])
				copy(rawBuf[16:], packet.Raw[12:16])
				copy(rawBuf[20:], packet.Raw[ipHeadLen+2:ipHeadLen+4])
				copy(rawBuf[22:], packet.Raw[ipHeadLen:ipHeadLen+2])
				ipHeadLen = 20
			}

			binary.BigEndian.PutUint16(rawBuf[ipHeadLen+4:], uint16(udpSize))
			copy(rawBuf[ipHeadLen+8:], response)

			packet.PacketLen = uint(packetSize)
			packet.Raw = rawBuf[:packetSize]
			packet.Addr.Data = 0x1
			packet.CalcNewChecksum(winDivertDNS)
		}

		if _, err = winDivertDNS.Send(packet); err != nil {
			slog.Error("winDivert error", "err", err)
			return
		}
	}
}
