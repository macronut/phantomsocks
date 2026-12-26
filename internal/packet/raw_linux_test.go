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

func TestBuildLinuxRandFlowIPv6Segment(t *testing.T) {
	laddr := &net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 43210}
	raddr := &net.TCPAddr{IP: net.ParseIP("2001:db8::20"), Port: 443}
	payload := []byte("hello-linux-randflow")

	var tracker RandFlowTracker
	raw1, err := buildLinuxRandFlowIPv6Segment(laddr, raddr, 1000, 2000, true, 0x12345678, 0, tracker.NextFlowLabel(), payload)
	if err != nil {
		t.Fatalf("buildLinuxRandFlowIPv6Segment #1: %v", err)
	}
	raw2, err := buildLinuxRandFlowIPv6Segment(laddr, raddr, 1000, 2000, true, 0x12345678, 64, tracker.NextFlowLabel(), payload)
	if err != nil {
		t.Fatalf("buildLinuxRandFlowIPv6Segment #2: %v", err)
	}

	fl1 := binary.BigEndian.Uint32(raw1[0:4]) & 0x000fffff
	fl2 := binary.BigEndian.Uint32(raw2[0:4]) & 0x000fffff
	if fl1 == 0 || fl2 == 0 || fl1 == fl2 {
		t.Fatalf("expected distinct non-zero FlowLabels, got %#x and %#x", fl1, fl2)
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
}
