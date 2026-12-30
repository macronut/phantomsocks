//go:build tunnel || masque

package tunproxy

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const packetBridgeQueueSize = 1024

// PacketBridge connects an external packet source/sink (such as Apple's
// NEPacketTunnelFlow or a Darwin utun socket) to a gVisor tunproxy.Stack.
type PacketBridge struct {
	ep     *channel.Endpoint
	stack  *Stack
	cancel context.CancelFunc
	done   chan struct{}

	closed    atomic.Bool
	closeOnce sync.Once
}

// NewPacketBridge creates a gVisor netstack backed by an in-memory channel
// endpoint. Outbound L3 packets produced by the stack are delivered to
// onOutbound with family equal to 4 (IPv4) or 6 (IPv6). The packet slice
// passed to onOutbound is reused between calls and is only valid until the
// callback returns; callers retaining it must copy it.
func NewPacketBridge(mtu int, cfg StackConfig, onOutbound func(packet []byte, family int)) (*PacketBridge, error) {
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mtu < MinMTU || mtu > MaxMTU {
		return nil, fmt.Errorf("TUN MTU %d out of range [%d, %d]", mtu, MinMTU, MaxMTU)
	}
	if onOutbound == nil {
		return nil, errors.New("outbound packet callback is required")
	}

	queueSize := cfg.BridgeQueueSize
	if queueSize <= 0 {
		queueSize = packetBridgeQueueSize
	}
	ep := channel.New(queueSize, uint32(mtu), "")
	st, err := NewStack(ep, cfg)
	if err != nil {
		ep.Close()
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	b := &PacketBridge{
		ep:     ep,
		stack:  st,
		cancel: cancel,
		done:   make(chan struct{}),
	}

	go b.pumpOutbound(ctx, mtu, onOutbound)
	return b, nil
}

func (b *PacketBridge) pumpOutbound(ctx context.Context, mtu int, onOutbound func(packet []byte, family int)) {
	defer close(b.done)
	scratch := make([]byte, mtu+64)
	for {
		pkt := b.ep.ReadContext(ctx)
		if pkt == nil {
			return
		}
		var family int
		switch pkt.NetworkProtocolNumber {
		case ipv4.ProtocolNumber:
			family = 4
		case ipv6.ProtocolNumber:
			family = 6
		}
		if family != 0 {
			size := pkt.Size()
			if size > 0 {
				if cap(scratch) < size {
					scratch = make([]byte, size)
				}
				out := scratch[:size]
				off := 0
				for _, sl := range pkt.AsSlices() {
					off += copy(out[off:], sl)
				}
				pkt.DecRef()
				onOutbound(out[:off], family)
				continue
			}
		}
		pkt.DecRef()
	}
}

// InjectInbound feeds a single raw L3 IPv4/IPv6 packet into the gVisor stack.
func (b *PacketBridge) InjectInbound(packet []byte) error {
	if len(packet) == 0 {
		return nil
	}
	var proto tcpip.NetworkProtocolNumber
	switch packet[0] >> 4 {
	case 4:
		proto = ipv4.ProtocolNumber
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return fmt.Errorf("unsupported IP version %d", packet[0]>>4)
	}

	if b.closed.Load() {
		return errors.New("packet bridge is closed")
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(packet),
	})
	b.ep.InjectInbound(proto, pkt)
	pkt.DecRef()
	return nil
}

// Close shuts down the gVisor stack and stops outbound packet delivery.
func (b *PacketBridge) Close() error {
	if b == nil {
		return nil
	}
	var closeErr error
	b.closeOnce.Do(func() {
		b.closed.Store(true)
		b.cancel()
		b.ep.Close()
		<-b.done
		closeErr = b.stack.Close()
	})
	return closeErr
}
