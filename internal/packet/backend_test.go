package packet

import (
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
	wantRandFlow := b.Name() == "windivert" || (runtime.GOOS == "linux" && (b.Name() == "rawsocket" || b.Name() == "user"))
	if _, ok := hints["rand-flow"]; ok != wantRandFlow {
		t.Fatalf("%s/%s backend rand-flow support = %v, want %v", runtime.GOOS, b.Name(), ok, wantRandFlow)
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

func TestRandFlowTrackerAndHelpers(t *testing.T) {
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

	var tracker RandFlowTracker
	tracker.Add(0xfffffffc, 8) // wraps around to 4
	if !tracker.Contains(0xfffffffc) || !tracker.Contains(0) || !tracker.Contains(3) {
		t.Fatal("expected wrapped sequence numbers to match")
	}
	if tracker.Contains(0xfffffffb) || tracker.Contains(4) {
		t.Fatal("expected out-of-range sequence numbers not to match")
	}
	tracker.PruneBefore(4)
	if !tracker.IsEmpty() {
		t.Fatal("expected tracker to be empty after pruning past range end")
	}

	var prev uint32
	for range 10000 {
		fl := tracker.NextFlowLabel()
		if fl == 0 || fl > 0xfffff {
			t.Fatalf("NextFlowLabel() = %#x, want in [1, 0xfffff]", fl)
		}
		if fl == prev {
			t.Fatalf("adjacent NextFlowLabel() repeated %#x", fl)
		}
		prev = fl
	}
}
