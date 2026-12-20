//go:build wireguard

package wireguard

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"sync"

	"github.com/macronut/phantomsocks/internal/packet"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// link bridges WireGuard's TUN interface to a private gVisor NIC.
type link struct {
	s         *stack.Stack
	ep        *channel.Endpoint
	events    chan tun.Event
	mtu       int
	pad       bool
	closeOnce sync.Once
}

func family(ip netip.Addr) tcpip.NetworkProtocolNumber {
	if ip.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func newOutboundLink(ips []netip.Addr, mtu int) (*link, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})
	l := newLink(mtu)
	l.s = s
	if err := s.CreateNIC(1, l.ep); err != nil {
		l.Close()
		return nil, errors.New(err.String())
	}
	for _, ip := range ips {
		a := tcpip.ProtocolAddress{Protocol: family(ip), AddressWithPrefix: netip.PrefixFrom(ip, ip.BitLen())}
		if err := s.AddProtocolAddress(1, a, stack.AddressProperties{}); err != nil {
			l.Close()
			return nil, errors.New(err.String())
		}
		dst := header.IPv4EmptySubnet
		if ip.Is6() {
			dst = header.IPv6EmptySubnet
		}
		s.AddRoute(tcpip.Route{Destination: dst, NIC: 1})
	}
	return l, nil
}
func (l *link) Name() (string, error)    { return "wireguard", nil }
func (l *link) File() *os.File           { return nil }
func (l *link) Events() <-chan tun.Event { return l.events }
func (l *link) MTU() (int, error)        { return l.mtu, nil }
func (l *link) BatchSize() int           { return 1 }
func (l *link) Close() error {
	l.closeOnce.Do(func() {
		close(l.events)
		l.ep.Close()
		if l.s != nil {
			l.s.Close()
			l.s.Wait()
		}
	})
	return nil
}
func (l *link) Read(buf [][]byte, sizes []int, offset int) (int, error) {
	pkt := l.ep.ReadContext(context.Background())
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	v := pkt.ToView()
	defer v.Release()
	n := copy(buf[0][offset:], v.AsSlice())
	if l.pad {
		room := min(len(buf[0])-offset-n, l.mtu-n)
		if padLen := packet.RandomPaddingLen(room); padLen > 0 {
			clear(buf[0][offset+n : offset+n+padLen])
			n += padLen
		}
	}
	sizes[0] = n
	return 1, nil
}
func (l *link) Write(buf [][]byte, offset int) (int, error) {
	for _, b := range buf {
		if len(b) <= offset {
			continue
		}
		p := b[offset:]
		var proto tcpip.NetworkProtocolNumber
		switch p[0] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			continue
		}
		// WireGuard reuses the receive buffer after Write returns.
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(slices.Clone(p))})
		l.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	return len(buf), nil
}

func newLink(mtu int) *link {
	return &link{ep: channel.New(256, uint32(mtu), ""), events: make(chan tun.Event), mtu: mtu}
}
