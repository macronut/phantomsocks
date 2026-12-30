//go:build pcap || (windows && windivert) || ((linux || darwin || freebsd) && rawsocket) || ((linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf)

package packet

import (
	"bytes"
	"encoding/binary"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	defaultTCPWindow    = 32767
	staleTimestampDelta = 3600000
)

// ConnectionInfo captures the link, IP, and TCP header state of a tracked connection.
type ConnectionInfo struct {
	Link         gopacket.LinkLayer
	IP           gopacket.NetworkLayer
	TCP          layers.TCP
	tfoInjected  bool
	sendLink     func([]byte) error
	lastRandFlow uint32
}

// TFOInjected reports whether the backend injected TFO payload data into the initial SYN packet.
func (info *ConnectionInfo) TFOInjected() bool {
	return info != nil && info.tfoInjected
}

// Seq returns the current tracked TCP sequence number.
func (info *ConnectionInfo) Seq() uint32 {
	return info.TCP.Seq
}

// SetSeq updates the tracked TCP sequence number.
func (info *ConnectionInfo) SetSeq(seq uint32) {
	info.TCP.Seq = seq
}

// AddTCPSeq advances the tracked TCP sequence number by delta bytes.
func (info *ConnectionInfo) AddTCPSeq(delta uint32) {
	info.TCP.Seq += delta
}

func (info *ConnectionInfo) nextRandFlowLabel() uint32 {
	if info == nil {
		return RandomFlowLabel()
	}
	var synFlow uint32
	if ip6, ok := info.IP.(*layers.IPv6); ok {
		synFlow = ip6.FlowLabel
	}
	fl := RandomFlowLabelExcluding2(synFlow, info.lastRandFlow)
	info.lastRandFlow = fl
	return fl
}

func makeStaleTimestampOption(tsVal, tsEcr uint32) layers.TCPOption {
	var optData [8]byte
	binary.BigEndian.PutUint32(optData[:4], tsVal-staleTimestampDelta)
	binary.BigEndian.PutUint32(optData[4:], tsEcr)
	return layers.TCPOption{
		OptionType:   layers.TCPOptionKindTimestamps,
		OptionLength: 8,
		OptionData:   optData[:],
	}
}

func badOptBytes(tcpHint uint32) []byte {
	if tcpHint&TCPHintBadOpt != 0 {
		// Remaining 4 bytes, declared length 255 (opsize > remaining).
		return []byte{253, 255, 0x00, 0x00}
	}
	return nil
}

func computeTCPChecksum(ipLayer gopacket.NetworkLayer, tcpBytes []byte) uint16 {
	var sum uint32
	switch ip := ipLayer.(type) {
	case *layers.IPv4:
		src := ip.SrcIP.To4()
		dst := ip.DstIP.To4()
		if len(src) != 4 || len(dst) != 4 {
			return 0
		}
		for i := 0; i < 4; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
			sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
		}
		sum += uint32(layers.IPProtocolTCP)
		sum += uint32(len(tcpBytes))
	case *layers.IPv6:
		src := ip.SrcIP.To16()
		dst := ip.DstIP.To16()
		if len(src) != 16 || len(dst) != 16 {
			return 0
		}
		for i := 0; i < 16; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
			sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
		}
		sum += uint32(len(tcpBytes))
		sum += uint32(layers.IPProtocolTCP)
	}
	for i := 0; i+1 < len(tcpBytes); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcpBytes[i : i+2]))
	}
	if len(tcpBytes)%2 == 1 {
		sum += uint32(tcpBytes[len(tcpBytes)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// buildModifiedTCP constructs a PSH/ACK TCP layer with standard option flags applied.
// When useConnTimeOpts is true, TCPHintWTIME reuses connInfo.TCP.Options instead of zeroed timestamps.
func buildModifiedTCP(connInfo *ConnectionInfo, tcpHint uint32, useConnTimeOpts bool) *layers.TCP {
	tcpLayer := &layers.TCP{
		SrcPort:    connInfo.TCP.SrcPort,
		DstPort:    connInfo.TCP.DstPort,
		Seq:        connInfo.TCP.Seq,
		Ack:        connInfo.TCP.Ack,
		DataOffset: 5,
		ACK:        true,
		PSH:        true,
		Window:     connInfo.TCP.Window,
	}

	if tcpHint&TCPHintWMD5 != 0 {
		tcpLayer.Options = []layers.TCPOption{
			{
				OptionType:   19,
				OptionLength: 16,
				OptionData:   []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			},
		}
	} else if tcpHint&TCPHintWTIME != 0 {
		if useConnTimeOpts {
			tcpLayer.Options = connInfo.TCP.Options
		} else {
			tcpLayer.Options = []layers.TCPOption{
				{
					OptionType:   8,
					OptionLength: 8,
					OptionData:   []byte{0, 0, 0, 0, 0, 0, 0, 0},
				},
			}
		}
	} else if tcpHint&TCPHintBadOpt != 0 {
		// Pad TCP options to the 40-byte maximum (60-byte header, doff=15), keeping valid Timestamp first
		// and placing the 4-byte malformed option placeholder at exact bytes 36..39 with zero trailing padding.
		optsLen := 0
		for _, opt := range connInfo.TCP.Options {
			if opt.OptionType == layers.TCPOptionKindTimestamps && len(opt.OptionData) == 8 {
				tcpLayer.Options = append(tcpLayer.Options,
					layers.TCPOption{OptionType: layers.TCPOptionKindNop},
					layers.TCPOption{OptionType: layers.TCPOptionKindNop},
					opt,
				)
				optsLen = 12
				break
			}
		}
		for optsLen < 36 {
			tcpLayer.Options = append(tcpLayer.Options, layers.TCPOption{OptionType: layers.TCPOptionKindNop})
			optsLen++
		}
		// 4-byte placeholder overwritten after gopacket serialization (FixLengths rewrites OptionLength).
		tcpLayer.Options = append(tcpLayer.Options, layers.TCPOption{
			OptionType:   253,
			OptionLength: 4,
			OptionData:   []byte{0, 0},
		})
	}

	return tcpLayer
}

// applyTCPHints applies ACK/SEQ/checksum hint modifications to tcpLayer and payload.
func applyTCPHints(tcpLayer *layers.TCP, payload []byte, tcpHint uint32) ([]byte, gopacket.SerializeOptions) {
	if tcpHint&TCPHintNACK != 0 {
		tcpLayer.ACK = false
		tcpLayer.Ack = 0
	} else if tcpHint&TCPHintWACK != 0 {
		tcpLayer.Ack += uint32(tcpLayer.Window)
	}

	options := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: tcpHint&TCPHintWCSUM == 0,
	}

	if tcpHint&TCPHintWSEQ != 0 {
		tcpLayer.Seq--
		fakePayload := make([]byte, len(payload)+1)
		fakePayload[0] = 0xFF
		copy(fakePayload[1:], payload)
		payload = fakePayload
	}

	return payload, options
}

func patchBadOptTCP(ipLayer gopacket.NetworkLayer, tcpBytes []byte, tcpHint uint32, computeChecksum bool) {
	badOpt := badOptBytes(tcpHint)
	if badOpt == nil || tcpHint&(TCPHintWMD5|TCPHintWTIME) != 0 {
		return
	}
	if len(tcpBytes) < 20 {
		return
	}
	tcpHdrLen := int(tcpBytes[12]>>4) * 4
	if tcpHdrLen < 24 || tcpHdrLen > len(tcpBytes) {
		return
	}
	copy(tcpBytes[tcpHdrLen-4:tcpHdrLen], badOpt)
	if computeChecksum {
		tcpBytes[16], tcpBytes[17] = 0, 0
		csum := computeTCPChecksum(ipLayer, tcpBytes)
		binary.BigEndian.PutUint16(tcpBytes[16:18], csum)
	}
}

var serializeBufPool = sync.Pool{
	New: func() any {
		return gopacket.NewSerializeBuffer()
	},
}

func getSerializeBuffer() gopacket.SerializeBuffer {
	sb := serializeBufPool.Get().(gopacket.SerializeBuffer)
	_ = sb.Clear()
	return sb
}

func putSerializeBuffer(sb gopacket.SerializeBuffer) {
	if sb == nil {
		return
	}
	_ = sb.Clear()
	serializeBufPool.Put(sb)
}

// shouldSkipIPv6OnlyFake reports whether a fake-packet injection must be skipped
// because the connection is IPv4 and only IPv6-specific fake hints are set
// (otherwise a valid fake segment would corrupt the IPv4 TCP stream).
func shouldSkipIPv6OnlyFake(ipLayer gopacket.NetworkLayer, tcpHint uint32) bool {
	if _, isV6 := ipLayer.(*layers.IPv6); isV6 {
		return false
	}
	return tcpHint&TCPHintIPv6Fake != 0 && tcpHint&(TCPHintFake&^TCPHintIPv6Fake) == 0
}

// serializePacketLayers serializes optional Ethernet link + IP + TCP + payload with optional TTL override.
func serializePacketLayers(
	link *layers.Ethernet,
	ipLayer gopacket.NetworkLayer,
	tcpLayer *layers.TCP,
	payload []byte,
	tcpHint uint32,
	ttl uint8,
	options gopacket.SerializeOptions,
) []byte {
	return serializePacketLayersWithFlow(link, ipLayer, tcpLayer, payload, tcpHint, ttl, 0, options)
}

// serializePacketLayersWithFlow serializes optional Ethernet link + IP + TCP + payload,
// overriding the IPv6 FlowLabel when TCPHintRandFlow is set without mutating ipLayer.
func serializePacketLayersWithFlow(
	link *layers.Ethernet,
	ipLayer gopacket.NetworkLayer,
	tcpLayer *layers.TCP,
	payload []byte,
	tcpHint uint32,
	ttl uint8,
	randFlow uint32,
	options gopacket.SerializeOptions,
) []byte {
	buffer := getSerializeBuffer()
	defer putSerializeBuffer(buffer)
	var (
		extBuf [ipv6DestOptLen + ipv6AHLen]byte
		extHdr []byte
		serBuf [5]gopacket.SerializableLayer
	)
	applyTTL := ttl > 0 && (tcpHint&TCPHintTTL != 0 || tcpHint == TCPHintNone)
	switch ip := ipLayer.(type) {
	case *layers.IPv4:
		ipCopy := *ip
		if applyTTL {
			ipCopy.TTL = ttl
		}
		tcpLayer.SetNetworkLayerForChecksum(&ipCopy)
		serLayers := serBuf[:0]
		if link != nil {
			serLayers = append(serLayers, link)
		}
		serLayers = append(serLayers, &ipCopy, tcpLayer, gopacket.Payload(payload))
		gopacket.SerializeLayers(buffer, options, serLayers...)
	case *layers.IPv6:
		ipCopy := *ip
		if applyTTL {
			ipCopy.HopLimit = ttl
		}
		if tcpHint&TCPHintRandFlow != 0 {
			fl := randFlow
			if fl == 0 || fl > 0xfffff || fl == ip.FlowLabel {
				fl = RandomFlowLabelExcluding(ip.FlowLabel)
			}
			ipCopy.FlowLabel = fl
		}
		var extNextHdr uint8
		extNextHdr, extHdr = AppendIPv6FakeExtHeader(extBuf[:0], tcpHint)
		if len(extHdr) > 0 {
			ipCopy.NextHeader = layers.IPProtocol(extNextHdr)
		}
		tcpLayer.SetNetworkLayerForChecksum(&ipCopy)
		serLayers := serBuf[:0]
		if link != nil {
			serLayers = append(serLayers, link)
		}
		serLayers = append(serLayers, &ipCopy)
		if len(extHdr) > 0 {
			serLayers = append(serLayers, gopacket.Payload(extHdr))
		}
		serLayers = append(serLayers, tcpLayer, gopacket.Payload(payload))
		gopacket.SerializeLayers(buffer, options, serLayers...)
	default:
		tcpLayer.SetNetworkLayerForChecksum(ipLayer)
	}

	raw := bytes.Clone(buffer.Bytes())
	if badOptBytes(tcpHint) != nil && tcpHint&(TCPHintWMD5|TCPHintWTIME) == 0 {
		tcpStart := 0
		if link != nil {
			tcpStart += 14
		}
		switch ipLayer.(type) {
		case *layers.IPv4:
			if tcpStart < len(raw) {
				tcpStart += int(raw[tcpStart]&0x0F) * 4
			}
		case *layers.IPv6:
			tcpStart += 40 + len(extHdr)
		}
		if tcpStart < len(raw) {
			patchBadOptTCP(ipLayer, raw[tcpStart:], tcpHint, options.ComputeChecksums)
		}
	}
	return raw
}
