//go:build windows && windivert

package packet

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/macronut/godivert"

	"github.com/macronut/phantomsocks/internal/dns"
)

func rewriteRedirectIPv4TCP(raw []byte, newSrc, newDst [4]byte, setSrcPort bool, newSrcPort uint16, setDstPort bool, newDstPort uint16) bool {
	if len(raw) < 20 || raw[0]>>4 != 4 {
		return false
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || len(raw) < ihl+4 {
		return false
	}
	copy(raw[12:16], newSrc[:])
	copy(raw[16:20], newDst[:])
	if setSrcPort {
		binary.BigEndian.PutUint16(raw[ihl:ihl+2], newSrcPort)
	}
	if setDstPort {
		binary.BigEndian.PutUint16(raw[ihl+2:ihl+4], newDstPort)
	}
	return true
}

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

	var sendMu sync.Mutex
	if forward {
		winDivertLock.Lock()
		forwardFilter := fmt.Sprintf("(%s) and (ip.SrcAddr>192.168.137.0 and ip.SrcAddr<192.168.137.255)", dstFilter)
		winDivertForward, err := godivert.WinDivertOpen(forwardFilter, 1, 0, 0)
		winDivertLock.Unlock()
		if err != nil {
			slog.Error("winDivert open forward failed", "filter", forwardFilter, "err", err)
			return
		}
		var (
			closeForwardOnce sync.Once
			forwardClosed    atomic.Bool
		)
		closeForward := func() {
			closeForwardOnce.Do(func() {
				forwardClosed.Store(true)
				_ = winDivertForward.Close()
			})
		}
		defer closeForward()

		go func() {
			defer closeForward()

			consecutiveErrs := 0
			for {
				pkt, err := winDivertForward.Recv()
				if err != nil {
					if forwardClosed.Load() {
						return
					}
					consecutiveErrs++
					slog.Error("winDivert forward recv failed", "err", err, "consecutive", consecutiveErrs)
					if consecutiveErrs >= winDivertMaxRecvErrors {
						return
					}
					time.Sleep(time.Duration(consecutiveErrs) * 20 * time.Millisecond)
					continue
				}
				consecutiveErrs = 0
				raw := pkt.Raw
				if len(raw) < 20 || raw[0]>>4 != 4 {
					continue
				}
				ihl := int(raw[0]&0x0f) * 4
				if ihl < 20 || len(raw) < ihl+4 {
					continue
				}
				src3 := raw[15]
				dst2, dst3 := raw[18], raw[19]
				dstPort := binary.BigEndian.Uint16(raw[ihl+2 : ihl+4])
				rewriteRedirectIPv4TCP(
					raw,
					[4]byte{127, src3, byte(dstPort >> 8), byte(dstPort)},
					[4]byte{127, 255, dst2, dst3},
					false, 0, true, uint16(toPort),
				)
				pkt.CalcNewChecksum(winDivertLocal)
				sendMu.Lock()
				_, _ = winDivertLocal.Send(pkt)
				sendMu.Unlock()
			}
		}()
	}

	var localIP [4]byte
	var hasLocalIP bool
	consecutiveErrs := 0
	for {
		pkt, err := winDivertLocal.Recv()
		if err != nil {
			consecutiveErrs++
			slog.Error("winDivert redirect recv failed", "err", err, "consecutive", consecutiveErrs)
			if consecutiveErrs >= winDivertMaxRecvErrors {
				return
			}
			time.Sleep(time.Duration(consecutiveErrs) * 20 * time.Millisecond)
			continue
		}
		consecutiveErrs = 0
		raw := pkt.Raw
		if len(raw) < 20 || raw[0]>>4 != 4 {
			continue
		}
		ihl := int(raw[0]&0x0f) * 4
		if ihl < 20 || len(raw) < ihl+4 {
			continue
		}

		src0, src2, src3 := raw[12], raw[14], raw[15]
		dst0, dst1, dst2, dst3 := raw[16], raw[17], raw[18], raw[19]
		dstPort := binary.BigEndian.Uint16(raw[ihl+2 : ihl+4])

		if src0 == 127 && dst0 == 127 {
			newSrc := [4]byte{targetIP[0], targetIP[1], src2, src3}
			newDst := [4]byte{dst0, dst1, dst2, dst3}
			if dst1 > 1 {
				newDst = [4]byte{192, 168, 137, dst1}
			} else if forward && hasLocalIP {
				newDst = localIP
			}
			rewriteRedirectIPv4TCP(
				raw,
				newSrc, newDst,
				true, uint16(dst2)<<8|uint16(dst3),
				false, 0,
			)
		} else {
			copy(localIP[:], raw[12:16])
			hasLocalIP = true
			rewriteRedirectIPv4TCP(
				raw,
				[4]byte{127, 0, byte(dstPort >> 8), byte(dstPort)},
				[4]byte{127, 255, dst2, dst3},
				false, 0, true, uint16(toPort),
			)
		}

		pkt.CalcNewChecksum(winDivertLocal)
		sendMu.Lock()
		_, _ = winDivertLocal.Send(pkt)
		sendMu.Unlock()
	}
}

var dnsRedirectBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

// RedirectDNS intercepts outbound UDP port 53 traffic on Windows via WinDivert,
// delegating query rewriting asynchronously to handle so slow DNS lookups never
// block unrelated system DNS traffic.
func (winDivertBackend) RedirectDNS(handle func(qname string, request []byte) ([]byte, bool)) {
	winDivertLock.Lock()
	winDivertDNS, err := godivert.NewWinDivertHandle("outbound and udp.DstPort=53")
	winDivertLock.Unlock()
	if err != nil {
		slog.Error("winDivert DNS open failed", "err", err)
		return
	}
	defer winDivertDNS.Close()

	const maxDNSWorkers = 128
	sem := make(chan struct{}, maxDNSWorkers)
	var sendMu sync.Mutex

	consecutiveErrs := 0
	for {
		pkt, err := winDivertDNS.Recv()
		if err != nil {
			consecutiveErrs++
			slog.Error("winDivert DNS recv failed", "err", err, "consecutive", consecutiveErrs)
			if consecutiveErrs >= winDivertMaxRecvErrors {
				return
			}
			time.Sleep(time.Duration(consecutiveErrs) * 20 * time.Millisecond)
			continue
		}
		consecutiveErrs = 0
		if len(pkt.Raw) < 28 {
			continue
		}
		ipv6 := pkt.Raw[0]>>4 == 6

		var ipHeadLen int
		if ipv6 {
			ipHeadLen = 40
		} else {
			ipHeadLen = int(pkt.Raw[0]&0xF) * 4
			if ipHeadLen < 20 {
				continue
			}
		}
		const udpHeadLen = 8
		if ipHeadLen+udpHeadLen >= len(pkt.Raw) {
			continue
		}
		request := pkt.Raw[ipHeadLen+udpHeadLen:]

		qname, _, _ := dns.GetQName(request)
		if qname == "" {
			slog.Warn("DNS malformed query")
			continue
		}

		select {
		case sem <- struct{}{}:
			go func(pkt *godivert.Packet, ipv6 bool, ipHeadLen int, qname string) {
				defer func() { <-sem }()
				req := pkt.Raw[ipHeadLen+udpHeadLen:]
				if response, ok := handle(qname, req); ok {
					bufPtr := dnsRedirectBufPool.Get().(*[]byte)
					rawBuf := *bufPtr
					udpSize := len(response) + 8
					var packetSize int
					if ipv6 {
						packetSize = 40 + udpSize
						if packetSize > 0xFFFF {
							dnsRedirectBufPool.Put(bufPtr)
							return
						}
						if cap(rawBuf) < packetSize {
							rawBuf = make([]byte, packetSize)
						}
						rawBuf = rawBuf[:packetSize]
						copy(rawBuf, []byte{96, 12, 19, 68, 0, 98, 17, 128})
						binary.BigEndian.PutUint16(rawBuf[4:], uint16(udpSize))
						copy(rawBuf[8:], pkt.Raw[24:40])
						copy(rawBuf[24:], pkt.Raw[8:24])
						copy(rawBuf[ipHeadLen:], pkt.Raw[ipHeadLen+2:ipHeadLen+4])
						copy(rawBuf[ipHeadLen+2:], pkt.Raw[ipHeadLen:ipHeadLen+2])
					} else {
						packetSize = 20 + udpSize
						if packetSize > 0xFFFF {
							dnsRedirectBufPool.Put(bufPtr)
							return
						}
						if cap(rawBuf) < packetSize {
							rawBuf = make([]byte, packetSize)
						}
						rawBuf = rawBuf[:packetSize]
						copy(rawBuf, []byte{69, 0, 1, 32, 141, 152, 64, 0, 64, 17, 150, 46})
						binary.BigEndian.PutUint16(rawBuf[2:], uint16(packetSize))
						copy(rawBuf[12:], pkt.Raw[16:20])
						copy(rawBuf[16:], pkt.Raw[12:16])
						copy(rawBuf[20:], pkt.Raw[ipHeadLen+2:ipHeadLen+4])
						copy(rawBuf[22:], pkt.Raw[ipHeadLen:ipHeadLen+2])
						ipHeadLen = 20
					}
					binary.BigEndian.PutUint16(rawBuf[ipHeadLen+4:], uint16(udpSize))
					copy(rawBuf[ipHeadLen+8:], response)

					pkt.PacketLen = uint(packetSize)
					pkt.Raw = rawBuf[:packetSize]
					pkt.Addr.Data = 0x1
					pkt.CalcNewChecksum(winDivertDNS)

					sendMu.Lock()
					_, err := winDivertDNS.Send(pkt)
					sendMu.Unlock()
					*bufPtr = rawBuf[:cap(rawBuf)]
					dnsRedirectBufPool.Put(bufPtr)
					if err != nil {
						slog.Error("winDivert error", "err", err)
					}
					return
				}

				sendMu.Lock()
				_, err := winDivertDNS.Send(pkt)
				sendMu.Unlock()
				if err != nil {
					slog.Error("winDivert error", "err", err)
				}
			}(pkt, ipv6, ipHeadLen, qname)
		default:
			sendMu.Lock()
			_, _ = winDivertDNS.Send(pkt)
			sendMu.Unlock()
		}
	}
}
