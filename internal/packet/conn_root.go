//go:build pcap || rawsocket || windivert

package packet

import (
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ConnectionInfo captures the link, IP, and TCP header state of a tracked connection.
type ConnectionInfo struct {
	Link        gopacket.LinkLayer
	IP          gopacket.NetworkLayer
	TCP         layers.TCP
	tfoInjected bool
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

type synInfo struct {
	Number uint32
	Hint   uint32
}

var (
	connSyn   sync.Map
	connInfo4 [65536]chan *ConnectionInfo
	connInfo6 [65536]chan *ConnectionInfo
)

// AddConn registers a pending outbound TCP SYN target with its hint bitmask.
func AddConn(synAddr string, hint uint32) {
	result, ok := connSyn.LoadOrStore(synAddr, synInfo{Number: 1, Hint: hint})
	if ok {
		info := result.(synInfo)
		info.Number++
		info.Hint = hint
		connSyn.Store(synAddr, info)
	}
}

// DelConn decrements or removes a pending outbound TCP SYN target registration.
func DelConn(synAddr string) {
	result, ok := connSyn.Load(synAddr)
	if ok {
		info := result.(synInfo)
		if info.Number > 1 {
			info.Number--
			connSyn.Store(synAddr, info)
		} else {
			connSyn.Delete(synAddr)
		}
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
