//go:build pcap || (windows && windivert) || ((linux || darwin || freebsd) && rawsocket) || ((linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf)

package packet

import (
	"bytes"
	"net"
	"testing"

	"github.com/google/gopacket/layers"
)

func TestBuildModifiedTCPAndHints(t *testing.T) {
	info := &ConnectionInfo{
		IP: &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      64,
			Protocol: layers.IPProtocolTCP,
			SrcIP:    net.IPv4(192, 0, 2, 1),
			DstIP:    net.IPv4(198, 51, 100, 2),
		},
		TCP: layers.TCP{
			SrcPort: 12345,
			DstPort: 443,
			Seq:     1000,
			Ack:     2000,
			Window:  32768,
			Options: []layers.TCPOption{
				{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 8, OptionData: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
			},
		},
	}

	// Verify sequence number accessors.
	if info.Seq() != 1000 {
		t.Fatalf("got seq %d, want 1000", info.Seq())
	}
	info.AddTCPSeq(10)
	if info.Seq() != 1010 {
		t.Fatalf("got seq %d after AddTCPSeq(10), want 1010", info.Seq())
	}
	info.SetSeq(1000)

	// Verify TCPHintWMD5 + TCPHintNACK + TCPHintWCSUM + TCPHintWSEQ.
	tcpLayer := buildModifiedTCP(info, TCPHintWMD5, false)
	if len(tcpLayer.Options) != 1 || tcpLayer.Options[0].OptionType != 19 {
		t.Fatalf("expected MD5 option (19), got %+v", tcpLayer.Options)
	}
	payload, opts := applyTCPHints(tcpLayer, []byte("hello"), TCPHintNACK|TCPHintWCSUM|TCPHintWSEQ)
	if tcpLayer.ACK || tcpLayer.Ack != 0 {
		t.Fatalf("expected NACK to clear ACK/Ack, got ACK=%v Ack=%d", tcpLayer.ACK, tcpLayer.Ack)
	}
	if opts.ComputeChecksums {
		t.Fatal("expected TCPHintWCSUM to disable checksum computation")
	}
	if tcpLayer.Seq != 999 || !bytes.Equal(payload, []byte("\xffhello")) {
		t.Fatalf("expected TCPHintWSEQ to decrement Seq and prepend 0xFF, got seq=%d payload=%x", tcpLayer.Seq, payload)
	}

	// Verify TCPHintWTIME with useConnTimeOpts=true vs false.
	tcpRaw := buildModifiedTCP(info, TCPHintWTIME, true)
	if len(tcpRaw.Options) != 1 || !bytes.Equal(tcpRaw.Options[0].OptionData, info.TCP.Options[0].OptionData) {
		t.Fatalf("expected raw TCPHintWTIME to reuse connInfo options, got %+v", tcpRaw.Options)
	}
	tcpPcap := buildModifiedTCP(info, TCPHintWTIME, false)
	if len(tcpPcap.Options) != 1 || tcpPcap.Options[0].OptionType != 8 || !bytes.Equal(tcpPcap.Options[0].OptionData, make([]byte, 8)) {
		t.Fatalf("expected pcap TCPHintWTIME to emit zeroed timestamp option, got %+v", tcpPcap.Options)
	}

	// Verify serialization with TTL override.
	raw := serializePacketLayers(nil, info.IP, tcpPcap, []byte("abc"), TCPHintTTL, 3, opts)
	if len(raw) == 0 {
		t.Fatal("serializePacketLayers returned empty bytes")
	}
	if info.IP.(*layers.IPv4).TTL != 3 {
		t.Fatalf("expected IPv4 TTL=3, got %d", info.IP.(*layers.IPv4).TTL)
	}
}
