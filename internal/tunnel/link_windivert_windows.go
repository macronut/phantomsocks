//go:build tunnel && windows && windivert

package tunnel

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/macronut/godivert"
)

func linkBackendSupported() bool { return true }

type winDivertLink struct {
	handle  *godivert.WinDivertHandle
	writeMu sync.Mutex
	closed  atomic.Bool
}

func winDivertProtocol41Filter(local, peer netip.Addr) string {
	filter := fmt.Sprintf("inbound and ip.Protocol == 41 and ip.DstAddr == %s", local)
	if peer.IsValid() {
		filter += fmt.Sprintf(" and ip.SrcAddr == %s", peer)
	}
	return filter
}

func openProtocol41Link(local, peer netip.Addr, _ string) (PacketLink, error) {
	filter := winDivertProtocol41Filter(local, peer)
	handle, err := godivert.WinDivertOpen(filter, 0, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("open WinDivert protocol 41 handle (%s): %w", filter, err)
	}
	return &winDivertLink{handle: handle}, nil
}

func (l *winDivertLink) ReadPacket(buf []byte) (int, error) {
	if l.closed.Load() {
		return 0, net.ErrClosed
	}
	pkt, err := l.handle.Recv()
	if err != nil {
		if l.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, err
	}
	if len(pkt.Raw) > len(buf) {
		return 0, io.ErrShortBuffer
	}
	return copy(buf, pkt.Raw), nil
}

func (l *winDivertLink) WritePacket(packet []byte) error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if l.closed.Load() {
		return net.ErrClosed
	}
	if len(packet) < ipv4Header {
		return fmt.Errorf("short outer IPv4 packet: %d bytes", len(packet))
	}

	var addr godivert.WinDivertAddress // Data == 0 => Outbound direction at network layer
	pkt := godivert.Packet{
		Raw:       packet,
		PacketLen: uint(len(packet)),
		Addr:      &addr,
	}
	_, err := l.handle.Send(&pkt)
	return err
}

func (l *winDivertLink) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	return l.handle.Close()
}
