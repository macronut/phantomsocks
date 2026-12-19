//go:build pcap || (windows && windivert) || ((linux || darwin || freebsd) && rawsocket) || ((linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf)

package packet

import (
	"encoding/binary"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	defaultTCPWindow    = 32767
	staleTimestampDelta = 3600000
)

// ConnectionInfo captures the link, IP, and TCP header state of a tracked connection.
type ConnectionInfo struct {
	Link        gopacket.LinkLayer
	IP          gopacket.NetworkLayer
	TCP         layers.TCP
	tfoInjected bool
	sendLink    func([]byte) error
	onRandFlow  func(startSeq, length uint32)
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

func (info *ConnectionInfo) addRandFlowRange(startSeq, length uint32) {
	if info != nil && info.onRandFlow != nil && length > 0 {
		info.onRandFlow(startSeq, length)
	}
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
	buffer := gopacket.NewSerializeBuffer()
	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	switch ip := ipLayer.(type) {
	case *layers.IPv4:
		if tcpHint&TCPHintTTL != 0 {
			ip.TTL = ttl
		}
		if link != nil {
			gopacket.SerializeLayers(buffer, options, link, ip, tcpLayer, gopacket.Payload(payload))
		} else {
			gopacket.SerializeLayers(buffer, options, ip, tcpLayer, gopacket.Payload(payload))
		}
	case *layers.IPv6:
		if tcpHint&TCPHintTTL != 0 {
			ip.HopLimit = ttl
		}
		if link != nil {
			gopacket.SerializeLayers(buffer, options, link, ip, tcpLayer, gopacket.Payload(payload))
		} else {
			gopacket.SerializeLayers(buffer, options, ip, tcpLayer, gopacket.Payload(payload))
		}
	}

	return buffer.Bytes()
}
