//go:build windows && windivert

package packet

import (
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/macronut/godivert"
)

var winDivertHintMap = selectHints(
	"none",
	"https", "h2", "h3",
	"ipv4", "ipv6", "fakeip",
	"move", "strip", "fronting", "tls1.3",
	"ttl", "w-md5", "n-ack", "w-ack", "w-csum", "w-seq", "w-time",
	"tfo", "udp", "quic", "no-tcp", "delay",
	"reverse", "df", "sat", "rand", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "keep-alive", "synx2", "zero",
	"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
)

var (
	connWait4     [65536]uint32
	connWait6     [65536]uint32
	winDivertLock sync.Mutex
	winDivert     *godivert.WinDivertHandle
)

type winDivertBackend struct {
	baseBackend
}

var defaultBackend Backend = winDivertBackend{}

func (winDivertBackend) Name() string            { return "windivert" }
func (winDivertBackend) Hints() map[string]Hints { return winDivertHintMap }
func (winDivertBackend) SupportsInjection() bool { return true }

func (b winDivertBackend) StartMonitor(devices []string) bool {
	for i := 0; i < 65536; i++ {
		connInfo4[i] = make(chan *ConnectionInfo, 1)
		connInfo6[i] = make(chan *ConnectionInfo, 1)
	}

	go b.monitorWinDivert(0)
	return true
}

func (b winDivertBackend) monitorWinDivert(layer uint8) {
	const filter = "tcp.Syn"

	var err error
	winDivertLock.Lock()
	winDivert, err = godivert.WinDivertOpen(filter, layer, 1, 0)
	winDivertLock.Unlock()
	if err != nil {
		slog.Error("winDivert open failed", "err", err)
		return
	}
	defer winDivert.Close()

	for {
		divertPacket, err := winDivert.Recv()
		if err != nil {
			slog.Error("winDivert recv failed", "err", err)
			continue
		}

		ipv6 := divertPacket.Raw[0]>>4 == 6
		var packet gopacket.Packet
		if ipv6 {
			packet = gopacket.NewPacket(divertPacket.Raw, layers.LayerTypeIPv6, gopacket.Default)
		} else {
			packet = gopacket.NewPacket(divertPacket.Raw, layers.LayerTypeIPv4, gopacket.Default)
		}

		ip := packet.NetworkLayer()
		tcp := packet.TransportLayer().(*layers.TCP)
		synack := tcp.SYN && tcp.ACK

		switch ip := ip.(type) {
		case *layers.IPv4:
			var (
				srcPort layers.TCPPort
				hint    uint32
			)
			if synack {
				hint = connWait4[tcp.DstPort]
				if hint == 0 {
					winDivert.Send(divertPacket)
					continue
				}
				srcPort = tcp.DstPort
			} else {
				srcPort = tcp.SrcPort
				addr := net.TCPAddr{IP: ip.DstIP, Port: int(tcp.DstPort)}
				if result, ok := connSyn.Load(addr.String()); ok {
					hint = result.(synInfo).Hint
				}
			}

			if hint == 0 {
				winDivert.Send(divertPacket)
				continue
			}

			if synack {
				srcIP := ip.DstIP
				ip.DstIP = ip.SrcIP
				ip.SrcIP = srcIP
				ip.TTL = 128

				tcp.DstPort = tcp.SrcPort
				tcp.SrcPort = srcPort
				ack := tcp.Seq + 1
				tcp.Seq = tcp.Ack - 1
				tcp.Ack = ack
			}

			ch := connInfo4[srcPort]
			connInfo := &ConnectionInfo{IP: ip, TCP: *tcp}

			if hint&(TCPHintTFO|TCPHintSYNX2) != 0 {
				if synack {
					if hint&TCPHintTFO != 0 {
						for _, op := range tcp.Options {
							if op.OptionType == 34 {
								tfoCookies.Store(ip.DstIP.String(), op.OptionData)
							}
						}
					}
					connWait4[srcPort] = 0
				} else if hint&TCPHintTFO != 0 {
					if ip.TTL < 128 {
						count := 1
						if hint&TCPHintSYNX2 != 0 {
							count = 2
						}

						tfoID := ip.TTL & 63
						ip.TTL = 128
						if tcp.SYN {
							payload := tfoPayload[tfoID]
							if payload != nil {
								ip.TOS = 0
								b.ModifyAndSendPacket(connInfo, payload, TCPHintTFO, 0, count)
								connWait4[srcPort] = hint
							} else {
								connInfo = nil
							}
						} else {
							ip.TOS = 0
							b.ModifyAndSendPacket(connInfo, nil, TCPHintTFO, 0, count)
							connInfo = nil
						}
					}
				} else if hint&TCPHintSYNX2 != 0 {
					winDivert.Send(divertPacket)
					sendPacket(packet)
				}
			} else {
				winDivert.Send(divertPacket)
			}

			go func() {
				select {
				case ch <- connInfo:
				case <-time.After(2 * time.Second):
				}
			}()
		case *layers.IPv6:
			var (
				srcPort layers.TCPPort
				hint    uint32
			)
			if synack {
				hint = connWait6[tcp.DstPort]
				if hint == 0 {
					winDivert.Send(divertPacket)
					continue
				}
				srcPort = tcp.DstPort
			} else {
				srcPort = tcp.SrcPort
				addr := net.TCPAddr{IP: ip.DstIP, Port: int(tcp.DstPort)}
				if result, ok := connSyn.Load(addr.String()); ok {
					hint = result.(synInfo).Hint
				}
			}

			if hint == 0 {
				winDivert.Send(divertPacket)
				continue
			}

			if synack {
				srcIP := ip.DstIP
				ip.DstIP = ip.SrcIP
				ip.SrcIP = srcIP
				ip.HopLimit = 64

				tcp.DstPort = tcp.SrcPort
				tcp.SrcPort = srcPort
				ack := tcp.Seq + 1
				tcp.Seq = tcp.Ack - 1
				tcp.Ack = ack
			}

			ch := connInfo6[srcPort]
			connInfo := &ConnectionInfo{IP: ip, TCP: *tcp}

			if hint&(TCPHintTFO|TCPHintSYNX2) != 0 {
				if synack {
					if hint&TCPHintTFO != 0 {
						for _, op := range tcp.Options {
							if op.OptionType == 34 {
								tfoCookies.Store(ip.DstIP.String(), op.OptionData)
							}
						}
					}
					connWait6[srcPort] = 0
				} else if hint&TCPHintTFO != 0 {
					if ip.HopLimit < 128 {
						count := 1
						if hint&TCPHintSYNX2 != 0 {
							count = 2
						}

						tfoID := ip.HopLimit & 63
						ip.HopLimit = 64
						if tcp.SYN {
							payload := tfoPayload[tfoID]
							if payload != nil {
								ip.TrafficClass = 0
								b.ModifyAndSendPacket(connInfo, payload, TCPHintTFO, 0, count)
								connWait6[srcPort] = hint
							} else {
								connInfo = nil
							}
						} else {
							ip.TrafficClass = 0
							b.ModifyAndSendPacket(connInfo, nil, TCPHintTFO, 0, count)
							connInfo = nil
						}
					}
				} else if hint&TCPHintSYNX2 != 0 {
					winDivert.Send(divertPacket)
					sendPacket(packet)
				}
			} else {
				winDivert.Send(divertPacket)
			}

			go func() {
				select {
				case ch <- connInfo:
				case <-time.After(2 * time.Second):
				}
			}()
		default:
			winDivert.Send(divertPacket)
		}
	}
}

func sendPacket(packet gopacket.Packet) error {
	payload := packet.LinkLayer().LayerPayload()

	var divertAddr godivert.WinDivertAddress
	divertPacket := godivert.Packet{
		Raw:       payload,
		PacketLen: uint(len(payload)),
		Addr:      &divertAddr,
	}
	divertPacket.ParseHeaders()

	_, err := winDivert.Send(&divertPacket)
	return err
}

func (winDivertBackend) ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	ipLayer := connInfo.IP

	var tcpLayer *layers.TCP
	if hint&TCPHintTFO != 0 {
		tcpLayer = &connInfo.TCP
		tcpLayer.Seq -= uint32(len(payload))
		var cookie []byte
		switch ip := ipLayer.(type) {
		case *layers.IPv4:
			if result, ok := tfoCookies.Load(ip.DstIP.String()); ok {
				cookie = result.([]byte)
			} else {
				payload = nil
			}
		case *layers.IPv6:
			result, ok := tfoCookies.Load(ip.DstIP.String())
			slog.Debug("TFO cookies", "dst", ip.DstIP.String(), "cookies", result)
			if ok {
				cookie = result.([]byte)
			} else {
				payload = nil
			}
		}

		tcpLayer.ECE = false
		tcpLayer.CWR = false
		tcpLayer.Options = append(connInfo.TCP.Options, layers.TCPOption{
			OptionType:   34,
			OptionLength: uint8(len(cookie)),
			OptionData:   cookie,
		})
	} else {
		tcpLayer = buildModifiedTCP(connInfo, hint, false)
	}

	payload, options := applyTCPHints(tcpLayer, payload, hint)
	raw := serializePacketLayers(nil, ipLayer, tcpLayer, payload, hint, ttl, options)

	var divertAddr godivert.WinDivertAddress
	divertPacket := godivert.Packet{
		Raw:       raw,
		PacketLen: uint(len(raw)),
		Addr:      &divertAddr,
	}
	divertPacket.ParseHeaders()

	for i := 0; i < count; i++ {
		if _, err := winDivert.Send(&divertPacket); err != nil {
			return err
		}
	}

	return nil
}

func (winDivertBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	addr := raddr.String()
	timeout := time.Millisecond * time.Duration(cfg.Timeout)

	if payload != nil {
		tfoID := int(tfoSynID) % 64
		tfoPayload[tfoID] = payload
		defer func() {
			tfoPayload[tfoID] = nil
		}()
	}

	AddConn(addr, cfg.TCPHint)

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

	laddr = conn.LocalAddr().(*net.TCPAddr)
	if raddr.IP.To4() != nil {
		select {
		case connInfo := <-connInfo4[laddr.Port]:
			DelConn(raddr.String())
			return conn, connInfo, nil
		case <-time.After(time.Second):
		}
	} else {
		select {
		case connInfo := <-connInfo6[laddr.Port]:
			DelConn(raddr.String())
			return conn, connInfo, nil
		case <-time.After(time.Second):
		}
	}

	DelConn(raddr.String())
	return conn, nil, nil
}
