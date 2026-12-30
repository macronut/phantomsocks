//go:build linux && rawsocket

package packet

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestSerializeLinuxRandFlowIPv6Segment(t *testing.T) {
	info := &ConnectionInfo{
		IP: &layers.IPv6{
			Version:    6,
			FlowLabel:  0x11111,
			NextHeader: layers.IPProtocolTCP,
			HopLimit:   64,
			SrcIP:      net.ParseIP("2001:db8::10"),
			DstIP:      net.ParseIP("2001:db8::20"),
		},
		TCP: layers.TCP{
			SrcPort: 43210,
			DstPort: 443,
			Seq:     1000,
			Ack:     2000,
			Window:  32768,
		},
	}
	payload := []byte("hello-linux-randflow")

	tcp1 := buildModifiedTCP(info, TCPHintRandFlow, false)
	p1, opts1 := applyTCPHints(tcp1, payload, TCPHintRandFlow)
	raw1 := serializePacketLayersWithFlow(nil, info.IP, tcp1, p1, TCPHintRandFlow, 64, info.nextRandFlowLabel(), opts1)

	tcp2 := buildModifiedTCP(info, TCPHintRandFlow, false)
	p2, opts2 := applyTCPHints(tcp2, payload, TCPHintRandFlow)
	raw2 := serializePacketLayersWithFlow(nil, info.IP, tcp2, p2, TCPHintRandFlow, 64, info.nextRandFlowLabel(), opts2)

	fl1 := binary.BigEndian.Uint32(raw1[0:4]) & 0x000fffff
	fl2 := binary.BigEndian.Uint32(raw2[0:4]) & 0x000fffff
	if fl1 == 0 || fl2 == 0 || fl1 == fl2 || fl1 == 0x11111 || fl2 == 0x11111 {
		t.Fatalf("expected distinct non-zero FlowLabels != 0x11111, got %#x and %#x", fl1, fl2)
	}

	pkt := gopacket.NewPacket(raw1, layers.LayerTypeIPv6, gopacket.Default)
	ip6, ok := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	if !ok || ip6.HopLimit != 64 || ip6.FlowLabel != fl1 {
		t.Fatalf("unexpected IPv6 layer: %+v", ip6)
	}
	tcpLayer, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok || tcpLayer.Seq != 1000 || tcpLayer.Ack != 2000 || !tcpLayer.ACK || !tcpLayer.PSH {
		t.Fatalf("unexpected TCP layer: %+v", tcpLayer)
	}
	if !bytes.Equal(tcpLayer.Payload, payload) {
		t.Fatalf("payload = %q, want %q", tcpLayer.Payload, payload)
	}
	if residual := computeTCPChecksum(info.IP, raw1[40:]); residual != 0 {
		t.Fatalf("expected valid TCP checksum (residual 0), got %#04x", residual)
	}
}
