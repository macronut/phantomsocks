//go:build tunnel && bpf

package tunnel

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/net/bpf"
)

func buildTestEthernetIPv4Frame(src, dst netip.Addr, proto byte) []byte {
	frame := make([]byte, ethHeaderLen+ipv4Header)
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv4)
	ip := frame[ethHeaderLen:]
	ip[0] = 0x45
	ip[9] = proto
	src4 := src.As4()
	dst4 := dst.As4()
	copy(ip[12:16], src4[:])
	copy(ip[16:20], dst4[:])
	return frame
}

func TestBuildProtocol41BPFFilter(t *testing.T) {
	local := netip.MustParseAddr("192.0.2.10")
	peer := netip.MustParseAddr("198.51.100.20")
	other := netip.MustParseAddr("203.0.113.11")

	arpFrame := make([]byte, ethARPLen)
	binary.BigEndian.PutUint16(arpFrame[12:14], etherTypeARP)

	ipv6Frame := make([]byte, ethHeaderLen+40)
	binary.BigEndian.PutUint16(ipv6Frame[12:14], 0x86dd)

	for _, withPeer := range []bool{false, true} {
		var p netip.Addr
		name := "no-peer"
		if withPeer {
			p = peer
			name = "with-peer"
		}
		t.Run(name, func(t *testing.T) {
			raw, err := buildProtocol41BPFFilter(local, p)
			if err != nil {
				t.Fatalf("buildProtocol41BPFFilter failed: %v", err)
			}
			insns, ok := bpf.Disassemble(raw)
			if !ok {
				t.Fatal("bpf.Disassemble failed")
			}
			vm, err := bpf.NewVM(insns)
			if err != nil {
				t.Fatalf("bpf.NewVM failed: %v", err)
			}

			cases := []struct {
				name   string
				frame  []byte
				accept bool
			}{
				{"arp", arpFrame, true},
				{"ipv6", ipv6Frame, false},
				{"proto41 peer->local", buildTestEthernetIPv4Frame(peer, local, ipv4Protocol), true},
				{"proto41 other->local", buildTestEthernetIPv4Frame(other, local, ipv4Protocol), !withPeer},
				{"proto41 peer->other", buildTestEthernetIPv4Frame(peer, other, ipv4Protocol), false},
				{"tcp peer->local", buildTestEthernetIPv4Frame(peer, local, 6), false},
			}
			for _, tc := range cases {
				out, err := vm.Run(tc.frame)
				if err != nil {
					t.Fatalf("%s: vm.Run failed: %v", tc.name, err)
				}
				if (out > 0) != tc.accept {
					t.Errorf("%s: accept=%v, want %v", tc.name, out > 0, tc.accept)
				}
			}
		})
	}
}
