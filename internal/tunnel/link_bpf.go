//go:build tunnel && bpf

package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/bpf"

	"github.com/macronut/phantomsocks/internal/packet"
)

type bpfTunnelFrameConn struct {
	conn packet.BPFFrameConn
}

func (c bpfTunnelFrameConn) ReadFrames(onFrame func([]byte)) error {
	err := c.conn.ReadFrames(onFrame)
	if errors.Is(err, packet.ErrBPFReadTimeout) {
		return errL2ReadTimeout
	}
	return err
}

func (c bpfTunnelFrameConn) WriteFrame(frame []byte) error {
	return c.conn.WriteFrame(frame)
}

func (c bpfTunnelFrameConn) Close() error {
	return c.conn.Close()
}

func buildProtocol41BPFFilter(local, peer netip.Addr) ([]bpf.RawInstruction, error) {
	if !local.Is4() {
		return nil, fmt.Errorf("invalid local IPv4 address %v", local)
	}
	local4 := local.As4()
	localVal := binary.BigEndian.Uint32(local4[:])

	extra := uint8(0)
	if peer.IsValid() {
		if !peer.Is4() {
			return nil, fmt.Errorf("invalid peer IPv4 address %v", peer)
		}
		extra = 2
	}

	prog := []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2}, // 0: EtherType
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherTypeARP, SkipTrue: 5 + extra, SkipFalse: 0},  // 1: ARP -> accept
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherTypeIPv4, SkipTrue: 0, SkipFalse: 5 + extra}, // 2: IPv4 -> 3, else -> reject
		bpf.LoadAbsolute{Off: 23, Size: 1}, // 3: IPv4 proto
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: ipv4Protocol, SkipTrue: 0, SkipFalse: 3 + extra}, // 4: proto 41 -> 5, else -> reject
		bpf.LoadAbsolute{Off: 30, Size: 4},                                                // 5: IPv4 dst
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: localVal, SkipTrue: 0, SkipFalse: 1 + extra}, // 6: dst == local -> next, else -> reject
	}
	if peer.IsValid() {
		peer4 := peer.As4()
		peerVal := binary.BigEndian.Uint32(peer4[:])
		prog = append(prog,
			bpf.LoadAbsolute{Off: 26, Size: 4},                                       // 7: IPv4 src
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: peerVal, SkipTrue: 0, SkipFalse: 1}, // 8: src == peer -> accept, else -> reject
		)
	}
	prog = append(prog,
		bpf.RetConstant{Val: 65535}, // accept
		bpf.RetConstant{Val: 0},     // reject
	)
	return bpf.Assemble(prog)
}

func openProtocol41Link(local, peer netip.Addr, device string) (PacketLink, error) {
	return openL2Protocol41Link(local, peer, device, "bpf", func(iface *net.Interface) (l2FrameConn, error) {
		rawFilter, err := buildProtocol41BPFFilter(local, peer)
		if err != nil {
			return nil, err
		}
		conn, err := packet.OpenBPFEthernet(iface.Name, rawFilter, 100*time.Millisecond)
		if err != nil {
			return nil, err
		}
		return bpfTunnelFrameConn{conn: conn}, nil
	})
}
