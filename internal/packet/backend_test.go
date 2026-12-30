package packet

import (
	"bytes"
	"encoding/binary"
	"net"
	"runtime"
	"testing"
	"time"
)

func TestCurrentBackend(t *testing.T) {
	b := Current()
	if b == nil {
		t.Fatal("Current() returned nil")
	}
	if b.Name() == "" {
		t.Fatal("Current().Name() is empty")
	}
	hints := b.Hints()
	if len(hints) == 0 {
		t.Fatal("Current().Hints() is empty")
	}
	if hints["tcp-frag"].TCP != TCPHintFrag {
		t.Fatalf("unexpected tcp-frag hint: got %+v", hints["tcp-frag"])
	}
	if hints["h3"].HTTP != HTTPHintHTTP3 || hints["h3"].UDP != UDPHintQUIC || hints["h3"].QUIC != 0 {
		t.Fatalf("unexpected h3 hint: got %+v", hints["h3"])
	}
	if hints["ttl"].IP != 0 || hints["ttl"].TCP != TCPHintTTL || hints["ttl"].QUIC != 0 || hints["ttl"].UDP != UDPHintTTL {
		t.Fatalf("expected ttl to set TCPHintTTL and UDPHintTTL, got %+v", hints["ttl"])
	}
	if hints["tcp-ttl"].IP != 0 || hints["tcp-ttl"].TCP != TCPHintTTL || hints["tcp-ttl"].QUIC != 0 || hints["tcp-ttl"].UDP != 0 {
		t.Fatalf("expected tcp-ttl to set only TCPHintTTL, got %+v", hints["tcp-ttl"])
	}
	if b.SupportsInjection() && (hints["df"].TCP != TCPHintDF || hints["df"].IP != 0) {
		t.Fatalf("expected df to set only TCPHintDF, got %+v", hints["df"])
	}
	if hints["fronting"].HTTP != (HTTPHintStrip|HTTPHintFronting) || hints["fronting"].TCP != 0 {
		t.Fatalf("expected fronting to imply strip, got %+v", hints["fronting"])
	}
	if hints["quic-ttl"].QUIC != (QUICHintFrag|QUICHintTTL) || hints["quic-ttl"].UDP != UDPHintQUIC || hints["quic-ttl"].TCP != 0 {
		t.Fatalf("expected quic-ttl to imply quic-frag and UDPHintQUIC, got %+v", hints["quic-ttl"])
	}
	if hints["quic-rand"].QUIC != (QUICHintFrag|QUICHintRand) || hints["quic-rand"].UDP != UDPHintQUIC || hints["quic-rand"].TCP != 0 {
		t.Fatalf("expected quic-rand to imply quic-frag and UDPHintQUIC without quic-ttl, got %+v", hints["quic-rand"])
	}
	if hints["quic-reverse"].QUIC != (QUICHintFrag|QUICHintReverse) || hints["quic-reverse"].UDP != UDPHintQUIC || hints["quic-reverse"].TCP != 0 {
		t.Fatalf("expected quic-reverse to imply quic-frag and UDPHintQUIC, got %+v", hints["quic-reverse"])
	}
	if hints["quic"].UDP != UDPHintQUIC || hints["quic"].QUIC != 0 || hints["quic"].TCP != 0 || hints["quic"].HTTP != 0 {
		t.Fatalf("expected quic to set only UDPHintQUIC, got %+v", hints["quic"])
	}
	if hints["quic-frag"].QUIC != QUICHintFrag || hints["quic-frag"].UDP != UDPHintQUIC || hints["quic-frag"].HTTP != 0 {
		t.Fatalf("expected quic-frag to be standalone QUIC hint, got %+v", hints["quic-frag"])
	}
	if hints["tls-subfrag"].TLS != TLSHintSubFrag || hints["tls-subfrag"].TCP != 0 || hints["tls-subfrag"].UDP != 0 {
		t.Fatalf("expected tls-subfrag to be standalone TLS hint, got %+v", hints["tls-subfrag"])
	}
	if hints["tls-diffver"].TLS != (TLSHintFrag|TLSHintDiffVer) || hints["tls-diffver"].TCP != 0 || hints["tls-diffver"].UDP != 0 {
		t.Fatalf("expected tls-diffver to imply tls-frag, got %+v", hints["tls-diffver"])
	}
	if hints["insecure"].TLS != TLSHintInsecure || hints["insecure"].TCP != 0 || hints["insecure"].UDP != 0 || hints["insecure"].HTTP != 0 {
		t.Fatalf("expected insecure to be standalone TLS hint, got %+v", hints["insecure"])
	}
	if TunnelHints()["insecure"].TLS != TLSHintInsecure {
		t.Fatalf("expected TunnelHints to include insecure, got %+v", TunnelHints()["insecure"])
	}
	if hints["quic-bogus"].QUIC != QUICHintBogus || hints["quic-bogus"].UDP != UDPHintQUIC || hints["quic-bogus"].TCP != 0 || hints["quic-bogus"].HTTP != 0 {
		t.Fatalf("expected quic-bogus to be standalone QUIC hint, got %+v", hints["quic-bogus"])
	}
	if hints["quic-ack"].QUIC != QUICHintACK || hints["quic-ack"].UDP != UDPHintQUIC || hints["quic-ack"].TCP != 0 || hints["quic-ack"].HTTP != 0 {
		t.Fatalf("expected quic-ack to be standalone QUIC hint, got %+v", hints["quic-ack"])
	}
	if b.Name() == "user" && b.SupportsInjection() {
		t.Fatal("user backend should not report SupportsInjection() == true")
	}
	if b.Name() != "user" && !b.SupportsInjection() {
		t.Fatalf("%s backend should report SupportsInjection() == true", b.Name())
	}
	if b.Name() == "windivert" && !b.SupportsTFOInjection() {
		t.Fatal("windivert backend should report SupportsTFOInjection() == true")
	}
	if b.Name() != "windivert" && b.SupportsTFOInjection() {
		t.Fatalf("%s backend should report SupportsTFOInjection() == false", b.Name())
	}
	if _, ok := TunnelHints()["rand-flow"]; !ok {
		t.Fatal("expected TunnelHints to include rand-flow")
	}
	if _, ok := ConnectIPHints()["rand-flow"]; !ok {
		t.Fatal("expected ConnectIPHints to include rand-flow")
	}
	if _, ok := ProxyDeviceHints()["rand-flow"]; ok {
		t.Fatal("expected ProxyDeviceHints not to include rand-flow")
	}
	wantRandFlow := b.Name() == "pcap" || b.Name() == "bpf" || b.Name() == "windivert" || (runtime.GOOS == "linux" && b.Name() == "rawsocket")
	if _, ok := hints["rand-flow"]; ok != wantRandFlow {
		t.Fatalf("%s/%s backend rand-flow support = %v, want %v", runtime.GOOS, b.Name(), ok, wantRandFlow)
	}

	ipv6FakeNames := []struct {
		name string
		bit  uint32
	}{
		{"ipv6-ah", TCPHintIPv6AH},
		{"ipv6-destopt", TCPHintIPv6DestOpt},
		{"ipv6-padn", TCPHintIPv6PadN},
	}
	for _, tc := range ipv6FakeNames {
		if allHints[tc.name].TCP != tc.bit || allHints[tc.name].IP != 0 {
			t.Fatalf("allHints[%q] = %+v, want TCP=%#x IP=0", tc.name, allHints[tc.name], tc.bit)
		}
		if TunnelHints()[tc.name].TCP != tc.bit {
			t.Fatalf("TunnelHints() missing %q", tc.name)
		}
		if ConnectIPHints()[tc.name].TCP != tc.bit {
			t.Fatalf("ConnectIPHints() missing %q", tc.name)
		}
		if _, ok := ProxyDeviceHints()[tc.name]; ok {
			t.Fatalf("ProxyDeviceHints() must not include %q", tc.name)
		}
		if _, ok := hints[tc.name]; ok != b.SupportsInjection() {
			t.Fatalf("%s backend %q support = %v, want %v", b.Name(), tc.name, ok, b.SupportsInjection())
		}
		if TCPHintFake&tc.bit == 0 || TCPHintInject&tc.bit == 0 || TCPHintModify&tc.bit == 0 {
			t.Fatalf("%q bit %#x must be included in TCPHintFake, TCPHintInject, and TCPHintModify", tc.name, tc.bit)
		}
	}
}

func TestEnsureFastOpenNonTCPAndTFOInjected(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	got, err := EnsureFastOpen(c1, nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, 0, 0, false, time.Second)
	if err != nil {
		t.Fatalf("EnsureFastOpen failed on non-TCP conn: %v", err)
	}
	if got != c1 {
		t.Fatalf("EnsureFastOpen returned unexpected conn")
	}

	var nilInfo *ConnectionInfo
	if nilInfo.TFOInjected() {
		t.Fatal("nil ConnectionInfo should report TFOInjected() == false")
	}
	var zeroInfo ConnectionInfo
	if zeroInfo.TFOInjected() {
		t.Fatal("zero ConnectionInfo should report TFOInjected() == false")
	}
}

func TestHintsMergeAndZero(t *testing.T) {
	var h Hints
	if !h.IsZero() {
		t.Fatal("zero Hints should report IsZero() == true")
	}
	h.Merge(allHints["ttl"])
	h.Merge(allHints["tls-frag"])
	h.Merge(allHints["tls-subfrag"])
	h.Merge(allHints["tls-diffver"])
	h.Merge(allHints["quic-frag"])
	h.Merge(allHints["quic-ttl"])
	h.Merge(allHints["quic-rand"])
	h.Merge(allHints["quic-reverse"])
	h.Merge(allHints["quic-bogus"])
	h.Merge(allHints["quic-ack"])
	if h.IsZero() {
		t.Fatal("merged Hints should not be zero")
	}
	wantTLS := TLSHintFrag | TLSHintSubFrag | TLSHintDiffVer
	wantQUIC := QUICHintFrag | QUICHintTTL | QUICHintRand | QUICHintReverse | QUICHintBogus | QUICHintACK
	if h.IP != 0 || h.TCP != TCPHintTTL || h.TLS != wantTLS || h.UDP != (UDPHintQUIC|UDPHintTTL) || h.QUIC != wantQUIC || h.HTTP != 0 {
		t.Fatalf("unexpected merged Hints: %+v", h)
	}
}

func TestRandFlowHelpers(t *testing.T) {
	for range 32 {
		fl := RandomFlowLabel()
		if fl == 0 || fl > 0xfffff {
			t.Fatalf("RandomFlowLabel() = %#x, want in [1, 0xfffff]", fl)
		}
	}

	hdr := []byte{0x6a, 0xb0, 0x00, 0x00}
	SetIPv6FlowLabel(hdr, 0x54321)
	if hdr[0] != 0x6a || hdr[1] != 0xb5 || hdr[2] != 0x43 || hdr[3] != 0x21 {
		t.Fatalf("SetIPv6FlowLabel = %x, want 6ab54321", hdr)
	}

	var prev uint32
	for range 10000 {
		fl := RandomFlowLabelExcluding(prev)
		if fl == 0 || fl > 0xfffff {
			t.Fatalf("RandomFlowLabelExcluding() = %#x, want in [1, 0xfffff]", fl)
		}
		if fl == prev {
			t.Fatalf("adjacent RandomFlowLabelExcluding() repeated %#x", fl)
		}
		prev = fl
	}

	const synFlow uint32 = 0x54321
	prev = 0
	for range 10000 {
		fl := RandomFlowLabelExcluding2(synFlow, prev)
		if fl == 0 || fl > 0xfffff || fl == synFlow || fl == prev {
			t.Fatalf("RandomFlowLabelExcluding2(%#x, %#x) = %#x", synFlow, prev, fl)
		}
		prev = fl
	}
}

func TestBuildIPv6FakeExtHeader(t *testing.T) {
	if next, ext := BuildIPv6FakeExtHeader(TCPHintNone); next != ipProtoTCP || len(ext) != 0 || IPv6FakeExtHeaderLen(TCPHintNone) != 0 {
		t.Fatalf("none: next=%d len=%d want next=6 len=0", next, len(ext))
	}

	// Single ipv6-ah: 24 bytes, NextHeader=6, PayloadLen=4, Reserved=0, SPI>=256, Seq=1.
	if next, ext := BuildIPv6FakeExtHeader(TCPHintIPv6AH); next != ipProtoAH || len(ext) != ipv6AHLen || IPv6FakeExtHeaderLen(TCPHintIPv6AH) != ipv6AHLen {
		t.Fatalf("ipv6-ah: next=%d len=%d", next, len(ext))
	} else {
		spi := binary.BigEndian.Uint32(ext[4:8])
		seq := binary.BigEndian.Uint32(ext[8:12])
		if ext[0] != ipProtoTCP || ext[1] != 4 || ext[2] != 0 || ext[3] != 0 || spi < 256 || seq != 1 {
			t.Fatalf("ipv6-ah malformed header: %x (spi=%d seq=%d)", ext, spi, seq)
		}
	}

	// Single ipv6-destopt: 8 bytes, unknown 01 TLV (0x41).
	wantDestOpt := []byte{ipProtoTCP, 0x00, 0x41, 0x04, 0x00, 0x00, 0x00, 0x00}
	if next, ext := BuildIPv6FakeExtHeader(TCPHintIPv6DestOpt); next != ipProtoDestOpt || !bytes.Equal(ext, wantDestOpt) || IPv6FakeExtHeaderLen(TCPHintIPv6DestOpt) != ipv6DestOptLen {
		t.Fatalf("ipv6-destopt: next=%d ext=%x, want next=60 ext=%x", next, ext, wantDestOpt)
	}

	// Single ipv6-padn: 8 bytes, non-zero PadN (0x01).
	wantPadN := []byte{ipProtoTCP, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x00}
	if next, ext := BuildIPv6FakeExtHeader(TCPHintIPv6PadN); next != ipProtoDestOpt || !bytes.Equal(ext, wantPadN) || IPv6FakeExtHeaderLen(TCPHintIPv6PadN) != ipv6DestOptLen {
		t.Fatalf("ipv6-padn: next=%d ext=%x, want next=60 ext=%x", next, ext, wantPadN)
	}

	// Combined ipv6-destopt + ipv6-padn: still 8 bytes.
	wantBothDest := []byte{ipProtoTCP, 0x00, 0x41, 0x00, 0x01, 0x02, 0x01, 0x00}
	if next, ext := BuildIPv6FakeExtHeader(TCPHintIPv6DestOpt | TCPHintIPv6PadN); next != ipProtoDestOpt || !bytes.Equal(ext, wantBothDest) || IPv6FakeExtHeaderLen(TCPHintIPv6DestOpt|TCPHintIPv6PadN) != ipv6DestOptLen {
		t.Fatalf("destopt+padn: next=%d ext=%x, want next=60 ext=%x", next, ext, wantBothDest)
	}

	// Combined ipv6-destopt + ipv6-ah: RFC 8200 order DestOpt(60) -> AH(51) -> TCP(6), 32 bytes.
	combo := TCPHintIPv6DestOpt | TCPHintIPv6AH
	if next, ext := BuildIPv6FakeExtHeader(combo); next != ipProtoDestOpt || len(ext) != ipv6DestOptLen+ipv6AHLen || IPv6FakeExtHeaderLen(combo) != ipv6DestOptLen+ipv6AHLen {
		t.Fatalf("destopt+ah: next=%d len=%d", next, len(ext))
	} else {
		if ext[0] != ipProtoAH || ext[8] != ipProtoTCP || ext[9] != 4 || binary.BigEndian.Uint32(ext[12:16]) < 256 {
			t.Fatalf("destopt+ah invalid chain: %x", ext)
		}
	}

	// Combined ipv6-padn + ipv6-ah: DestOpt(60, non-zero PadN) -> AH(51) -> TCP(6), 32 bytes.
	comboPad := TCPHintIPv6PadN | TCPHintIPv6AH
	if next, ext := BuildIPv6FakeExtHeader(comboPad); next != ipProtoDestOpt || len(ext) != ipv6DestOptLen+ipv6AHLen || IPv6FakeExtHeaderLen(comboPad) != ipv6DestOptLen+ipv6AHLen {
		t.Fatalf("padn+ah: next=%d len=%d", next, len(ext))
	} else {
		if ext[0] != ipProtoAH || ext[2] != 0x01 || ext[4] != 0x01 || ext[8] != ipProtoTCP {
			t.Fatalf("padn+ah invalid chain: %x", ext)
		}
	}
}
