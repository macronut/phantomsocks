//go:build wireguard

package wireguard

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/packet"
	"golang.zx2c4.com/wireguard/conn"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestHintsExposeUDP(t *testing.T) {
	h := Hints()
	for _, name := range []string{
		"udp-init-zero", "udp-init-quic", "udp-init-dns", "udp-init-stun", "udp-init-junk",
		"udp-ttl", "udp-padding", "udp-rand-keepalive",
	} {
		if _, ok := h[name]; !ok {
			t.Fatalf("wireguard.Hints() missing %q", name)
		}
	}
}

func TestAddressBindSendsDecoysBeforeInitiationOnly(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	b := &addressBind{
		ip:       netip.IPv4Unspecified(),
		initOpts: packet.UDPOptions{Hints: packet.UDPHintInitSTUN | packet.UDPHintInitDNS, SNI: "example.com"},
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	ep := &conn.StdNetEndpoint{AddrPort: srv.LocalAddr().(*net.UDPAddr).AddrPort()}

	// Transport packet (Type=4): no decoys
	transport := make([]byte, 32)
	binary.LittleEndian.PutUint32(transport[:4], 4)
	if err := b.Send([][]byte{transport}, ep); err != nil {
		t.Fatal(err)
	}

	// Initiation packet (148B, Type=1): DNS + STUN sent first
	initPkt := make([]byte, wgMessageInitiationSize)
	binary.LittleEndian.PutUint32(initPkt[:4], wgMessageInitiationType)
	if err := b.Send([][]byte{initPkt}, ep); err != nil {
		t.Fatal(err)
	}

	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	var gotSizes []int
	buf := make([]byte, 2048)
	for range 4 {
		n, _, err := srv.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read packet %d: %v", len(gotSizes), err)
		}
		gotSizes = append(gotSizes, n)
	}
	if gotSizes[0] != 32 {
		t.Fatalf("expected transport packet first (32B), got %d", gotSizes[0])
	}
	if gotSizes[2] != 20 {
		t.Fatalf("expected STUN packet (20B) before initiation, got sizes %v", gotSizes)
	}
	if gotSizes[3] != wgMessageInitiationSize {
		t.Fatalf("expected initiation packet (148B) last, got sizes %v", gotSizes)
	}
}

func TestLinkReadPaddingRespectsMTU(t *testing.T) {
	l := newLink(1420)
	l.pad = true
	defer l.Close()

	payload := make([]byte, 40)
	payload[0] = 0x45 // IPv4 header
	var list stack.PacketBufferList
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(payload)})
	list.PushBack(pkt)
	if _, err := l.ep.WritePackets(list); err != nil {
		t.Fatal(err)
	}
	pkt.DecRef()

	buf := make([]byte, 2048)
	for i := range buf {
		buf[i] = 0xaa
	}
	sizes := []int{0}
	if _, err := l.Read([][]byte{buf}, sizes, 16); err != nil {
		t.Fatal(err)
	}
	if sizes[0] <= len(payload) || sizes[0] > 1420 {
		t.Fatalf("expected padded size in (%d, 1420], got %d", len(payload), sizes[0])
	}
	for i := 16 + len(payload); i < 16+sizes[0]; i++ {
		if buf[i] != 0 {
			t.Fatalf("expected zero padding at offset %d, got %02x", i, buf[i])
		}
	}
}
