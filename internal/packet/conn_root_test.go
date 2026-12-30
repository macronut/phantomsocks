//go:build pcap || (windows && windivert) || ((linux || darwin || freebsd) && rawsocket) || ((linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf)

package packet

import (
	"bytes"
	"encoding/binary"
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

	// Verify serialization with TTL override does not mutate cached IP header.
	raw := serializePacketLayers(nil, info.IP, tcpPcap, []byte("abc"), TCPHintTTL, 3, opts)
	if len(raw) == 0 {
		t.Fatal("serializePacketLayers returned empty bytes")
	}
	if raw[8] != 3 {
		t.Fatalf("expected serialized IPv4 TTL=3, got %d", raw[8])
	}
	if info.IP.(*layers.IPv4).TTL != 64 {
		t.Fatalf("info.IP.(*layers.IPv4).TTL mutated to %d, want 64", info.IP.(*layers.IPv4).TTL)
	}

	// Verify malformed TCP option pads to 40 bytes (60-byte header, doff=15), preserves Timestamp first,
	// emits exact wire bytes, and keeps valid TCP checksum.
	tcpBad := buildModifiedTCP(info, TCPHintBadOpt, false)
	p, serOpts := applyTCPHints(tcpBad, []byte("hello"), TCPHintBadOpt)
	pkt := serializePacketLayers(nil, info.IP, tcpBad, p, TCPHintBadOpt, 64, serOpts)
	ipHdrLen := int(pkt[0]&0x0F) * 4
	tcpBytes := pkt[ipHdrLen:]
	tcpHdrLen := int(tcpBytes[12]>>4) * 4
	if tcpHdrLen != 60 {
		t.Fatalf("expected TCP header length 60 (20 + 40 options), got %d", tcpHdrLen)
	}
	gotOpts := tcpBytes[20:tcpHdrLen]
	wantOpts := make([]byte, 40)
	copy(wantOpts, []byte{1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8})
	for i := 12; i < 36; i++ {
		wantOpts[i] = 1
	}
	copy(wantOpts[36:], []byte{253, 255, 0, 0})
	if !bytes.Equal(gotOpts, wantOpts) {
		t.Fatalf("expected TCP options %x, got %x", wantOpts, gotOpts)
	}
	if gotSum := computeTCPChecksum(info.IP, tcpBytes); gotSum != 0 {
		t.Fatalf("expected valid TCP checksum (residual 0), got %#04x", gotSum)
	}
}

func TestSerializeIPv6FakeExtHeaders(t *testing.T) {
	ip6 := &layers.IPv6{
		Version:    6,
		NextHeader: layers.IPProtocolTCP,
		HopLimit:   64,
		SrcIP:      net.ParseIP("2001:db8::1"),
		DstIP:      net.ParseIP("2001:db8::2"),
	}
	info := &ConnectionInfo{
		IP: ip6,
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
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv6,
	}

	cases := []struct {
		name      string
		link      *layers.Ethernet
		hint      uint32
		wantNext  uint8
		wantExt   int
		wantBad   bool
		wantNoSum bool
	}{
		{"ipv6-ah", nil, TCPHintIPv6AH, ipProtoAH, 24, false, false},
		{"ipv6-destopt", nil, TCPHintIPv6DestOpt, ipProtoDestOpt, 8, false, false},
		{"ipv6-padn", nil, TCPHintIPv6PadN, ipProtoDestOpt, 8, false, false},
		{"ipv6-ah+badopt", nil, TCPHintIPv6AH | TCPHintBadOpt, ipProtoAH, 24, true, false},
		{"ipv6-ah+w-csum", nil, TCPHintIPv6AH | TCPHintWCSUM, ipProtoAH, 24, false, true},
		{"eth+destopt+ah", eth, TCPHintIPv6DestOpt | TCPHintIPv6AH, ipProtoDestOpt, 32, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tcpLayer := buildModifiedTCP(info, tc.hint, false)
			payload, opts := applyTCPHints(tcpLayer, []byte("hello"), tc.hint)
			raw := serializePacketLayers(tc.link, info.IP, tcpLayer, payload, tc.hint, 64, opts)

			// info.IP.NextHeader must never be mutated in place.
			if ip6.NextHeader != layers.IPProtocolTCP {
				t.Fatalf("ip6.NextHeader mutated to %d, want %d", ip6.NextHeader, layers.IPProtocolTCP)
			}

			ipStart := 0
			if tc.link != nil {
				ipStart = 14
			}
			if raw[ipStart+6] != tc.wantNext {
				t.Fatalf("IPv6 NextHeader = %d, want %d", raw[ipStart+6], tc.wantNext)
			}
			gotPayloadLen := int(binary.BigEndian.Uint16(raw[ipStart+4 : ipStart+6]))
			wantPayloadLen := len(raw) - (ipStart + 40)
			if gotPayloadLen != wantPayloadLen {
				t.Fatalf("IPv6 PayloadLength = %d, want %d", gotPayloadLen, wantPayloadLen)
			}

			tcpStart := ipStart + 40 + tc.wantExt
			tcpBytes := raw[tcpStart:]
			if tc.wantExt == 32 && raw[ipStart+40] != ipProtoAH {
				t.Fatalf("DestOpt next header = %d, want %d", raw[ipStart+40], ipProtoAH)
			}
			if tc.wantBad {
				hdrLen := int(tcpBytes[12]>>4) * 4
				if hdrLen != 60 || !bytes.Equal(tcpBytes[hdrLen-4:hdrLen], []byte{253, 255, 0, 0}) {
					t.Fatalf("expected badopt at TCP offset %d, got hdrLen=%d tail=%x", tcpStart, hdrLen, tcpBytes[hdrLen-4:hdrLen])
				}
			}
			residual := computeTCPChecksum(info.IP, tcpBytes)
			if tc.wantNoSum && residual == 0 {
				t.Fatalf("expected invalid TCP checksum for w-csum, got residual 0")
			}
			if !tc.wantNoSum && residual != 0 {
				t.Fatalf("expected valid TCP checksum (residual 0), got %#04x", residual)
			}
		})
	}
}

func TestSerializePacketLayersDoesNotMutateTTL(t *testing.T) {
	baseTCP := layers.TCP{
		SrcPort: 12345,
		DstPort: 443,
		Seq:     1000,
		Ack:     2000,
		Window:  32768,
	}

	t.Run("ipv4", func(t *testing.T) {
		ip4 := &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      64,
			Protocol: layers.IPProtocolTCP,
			SrcIP:    net.IPv4(192, 0, 2, 1),
			DstIP:    net.IPv4(198, 51, 100, 2),
		}
		info := &ConnectionInfo{IP: ip4, TCP: baseTCP}

		tcpFake := buildModifiedTCP(info, TCPHintTTL, false)
		fakePayload, fakeOpts := applyTCPHints(tcpFake, []byte("fake"), TCPHintTTL)
		fakeRaw := serializePacketLayers(nil, info.IP, tcpFake, fakePayload, TCPHintTTL, 2, fakeOpts)
		if fakeRaw[8] != 2 {
			t.Fatalf("fake IPv4 TTL = %d, want 2", fakeRaw[8])
		}
		if ip4.TTL != 64 {
			t.Fatalf("ip4.TTL mutated after fake packet: got %d, want 64", ip4.TTL)
		}

		tcpReal := buildModifiedTCP(info, TCPHintNone, false)
		realPayload, realOpts := applyTCPHints(tcpReal, []byte("real"), TCPHintNone)
		realRaw := serializePacketLayers(nil, info.IP, tcpReal, realPayload, TCPHintNone, 64, realOpts)
		if realRaw[8] != 64 {
			t.Fatalf("real IPv4 TTL = %d, want 64", realRaw[8])
		}
		if ip4.TTL != 64 {
			t.Fatalf("ip4.TTL mutated after real packet: got %d, want 64", ip4.TTL)
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		ip6 := &layers.IPv6{
			Version:    6,
			NextHeader: layers.IPProtocolTCP,
			HopLimit:   64,
			SrcIP:      net.ParseIP("2001:db8::1"),
			DstIP:      net.ParseIP("2001:db8::2"),
		}
		info := &ConnectionInfo{IP: ip6, TCP: baseTCP}

		tcpFake := buildModifiedTCP(info, TCPHintTTL, false)
		fakePayload, fakeOpts := applyTCPHints(tcpFake, []byte("fake"), TCPHintTTL)
		fakeRaw := serializePacketLayers(nil, info.IP, tcpFake, fakePayload, TCPHintTTL, 2, fakeOpts)
		if fakeRaw[7] != 2 {
			t.Fatalf("fake IPv6 HopLimit = %d, want 2", fakeRaw[7])
		}
		if ip6.HopLimit != 64 {
			t.Fatalf("ip6.HopLimit mutated after fake packet: got %d, want 64", ip6.HopLimit)
		}

		tcpReal := buildModifiedTCP(info, TCPHintNone, false)
		realPayload, realOpts := applyTCPHints(tcpReal, []byte("real"), TCPHintNone)
		realRaw := serializePacketLayers(nil, info.IP, tcpReal, realPayload, TCPHintNone, 64, realOpts)
		if realRaw[7] != 64 {
			t.Fatalf("real IPv6 HopLimit = %d, want 64", realRaw[7])
		}
		if ip6.HopLimit != 64 {
			t.Fatalf("ip6.HopLimit mutated after real packet: got %d, want 64", ip6.HopLimit)
		}
	})
}

func TestShouldSkipIPv6OnlyFake(t *testing.T) {
	ip4 := &layers.IPv4{Version: 4, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	ip6 := &layers.IPv6{Version: 6, NextHeader: layers.IPProtocolTCP, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}

	if !shouldSkipIPv6OnlyFake(ip4, TCPHintIPv6AH) {
		t.Fatal("expected IPv4 + ipv6-ah to be skipped")
	}
	if !shouldSkipIPv6OnlyFake(ip4, TCPHintIPv6DestOpt|TCPHintIPv6PadN) {
		t.Fatal("expected IPv4 + ipv6-destopt|ipv6-padn to be skipped")
	}
	if shouldSkipIPv6OnlyFake(ip4, TCPHintIPv6AH|TCPHintTTL) {
		t.Fatal("expected IPv4 + ipv6-ah|ttl NOT to be skipped")
	}
	if shouldSkipIPv6OnlyFake(ip4, TCPHintNone) {
		t.Fatal("expected IPv4 + none NOT to be skipped")
	}
	if shouldSkipIPv6OnlyFake(ip6, TCPHintIPv6AH) {
		t.Fatal("expected IPv6 + ipv6-ah NOT to be skipped")
	}
}

func TestSerializeIPv6RandFlow(t *testing.T) {
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv6,
	}

	for _, synFlow := range []uint32{0, 0xabcde} {
		ip6 := &layers.IPv6{
			Version:    6,
			FlowLabel:  synFlow,
			NextHeader: layers.IPProtocolTCP,
			HopLimit:   64,
			SrcIP:      net.ParseIP("2001:db8::1"),
			DstIP:      net.ParseIP("2001:db8::2"),
		}
		info := &ConnectionInfo{
			IP: ip6,
			TCP: layers.TCP{
				SrcPort: 12345,
				DstPort: 443,
				Seq:     1000,
				Ack:     2000,
				Window:  32768,
			},
		}

		var prev uint32
		for range 16 {
			fl := info.nextRandFlowLabel()
			if fl == 0 || fl > 0xfffff || fl == synFlow || fl == prev {
				t.Fatalf("synFlow=%#x prev=%#x got invalid rand flow %#x", synFlow, prev, fl)
			}
			prev = fl

			tcpLayer := buildModifiedTCP(info, TCPHintRandFlow, false)
			payload, opts := applyTCPHints(tcpLayer, []byte("hello"), TCPHintRandFlow)
			raw := serializePacketLayersWithFlow(eth, info.IP, tcpLayer, payload, TCPHintRandFlow, 64, fl, opts)

			if ip6.FlowLabel != synFlow {
				t.Fatalf("ip6.FlowLabel mutated to %#x, want %#x", ip6.FlowLabel, synFlow)
			}
			gotFL := binary.BigEndian.Uint32(raw[14:18]) & 0x000fffff
			if gotFL != fl {
				t.Fatalf("wire FlowLabel = %#x, want %#x", gotFL, fl)
			}
			if residual := computeTCPChecksum(info.IP, raw[54:]); residual != 0 {
				t.Fatalf("expected valid TCP checksum (residual 0), got %#04x", residual)
			}
		}
	}
}
