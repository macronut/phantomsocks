//go:build masque

package masque

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/macronut/phantomsocks/internal/quic"
)

const (
	connectIPNICID      = 1
	connectIPDefaultMTU = 1280
	connectIPMinMTU     = 1200
	connectIPMaxMTU     = 1480
)

type datagramTooLargeError struct {
	MaxDatagramPayloadSize int64
}

func (e *datagramTooLargeError) Error() string {
	return fmt.Sprintf("connect-ip datagram too large (max payload %d)", e.MaxDatagramPayloadSize)
}

// connectIPStack is a dual-stack userspace IPv4/IPv6 gVisor netstack whose raw L3
// IP packets are carried in RFC 9484 HTTP/3 datagrams (Context ID 0).
type connectIPStack struct {
	mtu      int
	stack    *stack.Stack
	endpoint *channel.Endpoint

	mu          sync.RWMutex
	assigned    []netip.Prefix
	local4      netip.Addr
	local6      netip.Addr
	activeAddrs []tcpip.ProtocolAddress
	peerRoutes  []ipAddressRange

	// Immutable lock-free snapshots for per-packet sendLoop / handleInboundDatagram checks.
	assignedSnap   atomic.Pointer[[]netip.Prefix]
	peerRoutesSnap atomic.Pointer[[]ipAddressRange]
}

func newConnectIPStack(mtu int) (*connectIPStack, error) {
	if mtu == 0 {
		mtu = connectIPDefaultMTU
	}
	if mtu < connectIPMinMTU || mtu > connectIPMaxMTU {
		return nil, fmt.Errorf("connect-ip MTU %d out of range [%d, %d]", mtu, connectIPMinMTU, connectIPMaxMTU)
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	})
	ep := channel.New(1024, uint32(mtu), "")
	cs := &connectIPStack{
		mtu:      mtu,
		stack:    s,
		endpoint: ep,
	}

	cc := tcpip.CongestionControlOption("cubic")
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc); err != nil {
		cs.Close()
		return nil, fmt.Errorf("configure TCP congestion control: %s", err)
	}
	if err := s.CreateNIC(connectIPNICID, ep); err != nil {
		cs.Close()
		return nil, fmt.Errorf("create connect-ip NIC: %s", err)
	}
	return cs, nil
}

func (s *connectIPStack) Close() {
	s.stack.Close()
	s.endpoint.Close()
	s.stack.Wait()
}

func hostAddrFromPrefix(p netip.Prefix) netip.Addr {
	addr := p.Addr().Unmap()
	if (addr.Is4() && p.Bits() == 32) || (addr.Is6() && p.Bits() == 128) {
		return addr
	}
	if next := addr.Next(); next.IsValid() && p.Contains(next) {
		return next
	}
	return addr
}

func (s *connectIPStack) SetAssignedPrefixes(prefixes []netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var (
		local4   netip.Addr
		local6   netip.Addr
		newAddrs []tcpip.ProtocolAddress
	)
	for _, p := range prefixes {
		addr := hostAddrFromPrefix(p)
		if !addr.IsValid() {
			continue
		}
		if addr.Is4() {
			if !local4.IsValid() {
				local4 = addr
			}
			newAddrs = append(newAddrs, tcpip.ProtocolAddress{
				Protocol:          ipv4.ProtocolNumber,
				AddressWithPrefix: netip.PrefixFrom(addr, p.Bits()),
			})
		} else if addr.Is6() {
			if !local6.IsValid() {
				local6 = addr
			}
			newAddrs = append(newAddrs, tcpip.ProtocolAddress{
				Protocol:          ipv6.ProtocolNumber,
				AddressWithPrefix: netip.PrefixFrom(addr, p.Bits()),
			})
		}
	}

	for _, old := range s.activeAddrs {
		_ = s.stack.RemoveAddress(connectIPNICID, old.AddressWithPrefix.Addr())
	}
	s.activeAddrs = nil

	for _, pa := range newAddrs {
		if err := s.stack.AddProtocolAddress(connectIPNICID, pa, stack.AddressProperties{}); err != nil {
			return fmt.Errorf("add connect-ip address %s: %s", pa.AddressWithPrefix, err)
		}
		s.activeAddrs = append(s.activeAddrs, pa)
	}

	cloned := slices.Clone(prefixes)
	s.assigned = cloned
	s.assignedSnap.Store(&cloned)
	s.local4 = local4
	s.local6 = local6
	return nil
}

func (s *connectIPStack) SetPeerRoutes(ranges []ipAddressRange) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cloned := slices.Clone(ranges)
	s.peerRoutes = cloned
	s.peerRoutesSnap.Store(&cloned)
	var has4, has6 bool
	for _, r := range ranges {
		if r.Start.Is4() {
			has4 = true
		} else {
			has6 = true
		}
	}

	var table []tcpip.Route
	if has4 {
		table = append(table, tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: connectIPNICID})
	}
	if has6 {
		table = append(table, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: connectIPNICID})
	}
	s.stack.SetRouteTable(table)
}

func (s *connectIPStack) hasAssignedAddress() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.local4.IsValid() || s.local6.IsValid()
}

func (s *connectIPStack) hasPeerRoutes() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.peerRoutes) > 0
}

func (s *connectIPStack) localAddr() netip.Addr {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.local6.IsValid() {
		return s.local6
	}
	return s.local4
}

func (s *connectIPStack) localAddrFor(dst netip.Addr) (netip.Addr, tcpip.NetworkProtocolNumber, error) {
	dst = dst.Unmap()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if dst.Is4() {
		if !s.local4.IsValid() {
			return netip.Addr{}, 0, errors.New("connect-ip tunnel has no assigned IPv4 address")
		}
		return s.local4, ipv4.ProtocolNumber, nil
	}
	if dst.Is6() && dst.Zone() == "" {
		if !s.local6.IsValid() {
			return netip.Addr{}, 0, errors.New("connect-ip tunnel has no assigned IPv6 address")
		}
		return s.local6, ipv6.ProtocolNumber, nil
	}
	return netip.Addr{}, 0, fmt.Errorf("invalid destination address %s", dst)
}

func (s *connectIPStack) routeAllowed(dst netip.Addr, proto uint8) bool {
	routesPtr := s.peerRoutesSnap.Load()
	if routesPtr == nil {
		return false
	}
	for _, r := range *routesPtr {
		if r.contains(dst, proto) {
			return true
		}
	}
	return false
}

func (s *connectIPStack) isAssignedDestination(dst netip.Addr) bool {
	dst = dst.Unmap()
	assignedPtr := s.assignedSnap.Load()
	if assignedPtr == nil {
		return false
	}
	for _, p := range *assignedPtr {
		if p.Contains(dst) {
			return true
		}
	}
	return false
}

func (s *connectIPStack) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dst := addr.Addr().Unmap()
	_, netProto, err := s.localAddrFor(dst)
	if err != nil {
		return nil, err
	}
	if !s.routeAllowed(dst, uint8(header.TCPProtocolNumber)) {
		return nil, fmt.Errorf("connect-ip peer does not advertise route for tcp %s", dst)
	}

	var queue waiter.Queue
	ep, tcperr := s.stack.NewEndpoint(tcp.ProtocolNumber, netProto, &queue)
	if tcperr != nil {
		return nil, fmt.Errorf("create connect-ip TCP endpoint: %s", tcperr)
	}

	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents)
	queue.EventRegister(&entry)
	defer queue.EventUnregister(&entry)

	tcperr = ep.Connect(tcpip.FullAddress{
		NIC:  connectIPNICID,
		Addr: tcpip.AddrFromSlice(dst.AsSlice()),
		Port: addr.Port(),
	})
	if _, connecting := tcperr.(*tcpip.ErrConnectStarted); connecting {
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, ctx.Err()
		case <-ready:
		}
		tcperr = ep.LastError()
	}
	if tcperr != nil {
		ep.Close()
		return nil, fmt.Errorf("connect connect-ip TCP to %s: %s", addr, tcperr)
	}
	return gonet.NewTCPConn(&queue, ep), nil
}

func (s *connectIPStack) DialUDP(addr netip.AddrPort) (net.Conn, error) {
	dst := addr.Addr().Unmap()
	local, netProto, err := s.localAddrFor(dst)
	if err != nil {
		return nil, err
	}
	if !s.routeAllowed(dst, uint8(header.UDPProtocolNumber)) {
		return nil, fmt.Errorf("connect-ip peer does not advertise route for udp %s", dst)
	}
	return gonet.DialUDP(
		s.stack,
		&tcpip.FullAddress{NIC: connectIPNICID, Addr: tcpip.AddrFromSlice(local.AsSlice())},
		&tcpip.FullAddress{NIC: connectIPNICID, Addr: tcpip.AddrFromSlice(dst.AsSlice()), Port: addr.Port()},
		netProto,
	)
}

func parseRawIPHeader(raw []byte) (version byte, dst netip.Addr, proto uint8, ttl uint8, ok bool) {
	if len(raw) < header.IPv4MinimumSize {
		return 0, netip.Addr{}, 0, 0, false
	}
	switch raw[0] >> 4 {
	case 4:
		ihl := int(raw[0]&0x0f) * 4
		totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
		if ihl < header.IPv4MinimumSize || totalLen < ihl || totalLen > len(raw) {
			return 0, netip.Addr{}, 0, 0, false
		}
		return 4, netip.AddrFrom4([4]byte(raw[16:20])), raw[9], raw[8], true
	case 6:
		if len(raw) < header.IPv6MinimumSize {
			return 0, netip.Addr{}, 0, 0, false
		}
		payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
		if len(raw) < header.IPv6MinimumSize+payloadLen {
			return 0, netip.Addr{}, 0, 0, false
		}
		return 6, netip.AddrFrom16([16]byte(raw[24:40])), raw[6], raw[7], true
	default:
		return 0, netip.Addr{}, 0, 0, false
	}
}

func (s *connectIPStack) runDatagrams(
	ctx context.Context,
	sendFn func([]byte) error,
	recvFn func(context.Context) ([]byte, error),
) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan error, 2)
	go func() { results <- s.sendLoop(ctx, sendFn) }()
	go func() { results <- s.receiveLoop(ctx, recvFn) }()

	select {
	case err := <-results:
		cancel()
		<-results
		return err
	case <-ctx.Done():
		<-results
		<-results
		return nil
	}
}

func (s *connectIPStack) sendLoop(ctx context.Context, sendFn func([]byte) error) error {
	frameBuf := make([]byte, 0, s.mtu+16)
	for ctx.Err() == nil {
		pkt := s.endpoint.ReadContext(ctx)
		if pkt == nil {
			return nil
		}

		// RFC 9484 Section 6: Context ID = 0 followed by raw IP packet.
		// Copy directly from pkt.AsSlices() to avoid intermediate pkt.ToView() allocation/copy.
		frameBuf = quic.AppendVarint(frameBuf[:0], ipDatagramContextID)
		ipStart := len(frameBuf)
		for _, sl := range pkt.AsSlices() {
			frameBuf = append(frameBuf, sl...)
		}
		pkt.DecRef()

		raw := frameBuf[ipStart:]
		ver, dst, proto, ttl, ok := parseRawIPHeader(raw)
		if !ok || ttl == 0 || !s.routeAllowed(dst, proto) {
			continue
		}

		err := sendFn(frameBuf)
		if err != nil {
			if tooLarge, isTooLarge := errors.AsType[*datagramTooLargeError](err); isTooLarge {
				maxIP := int(tooLarge.MaxDatagramPayloadSize) - quic.VarintLen(ipDatagramContextID)
				if maxIP > 0 {
					s.injectPacketTooBig(ver, raw, uint32(maxIP))
				}
				continue
			}
			return fmt.Errorf("send connect-ip datagram: %w", err)
		}
	}
	return nil
}

func (s *connectIPStack) handleInboundDatagram(dgram []byte) {
	contextID, n, err := quic.ParseVarint(dgram)
	if err != nil {
		slog.Debug("ignoring malformed connect-ip datagram", "err", err)
		return
	}
	// RFC 9484 Section 6: unknown/non-zero context IDs are ignored.
	if contextID != ipDatagramContextID {
		return
	}
	payload := dgram[n:]
	ver, dst, _, _, ok := parseRawIPHeader(payload)
	if !ok || !s.isAssignedDestination(dst) {
		return
	}

	var netProto tcpip.NetworkProtocolNumber
	switch ver {
	case 4:
		netProto = ipv4.ProtocolNumber
		payload = payload[:int(binary.BigEndian.Uint16(payload[2:4]))]
	case 6:
		netProto = ipv6.ProtocolNumber
		payload = payload[:header.IPv6MinimumSize+int(binary.BigEndian.Uint16(payload[4:6]))]
	default:
		return
	}

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(payload),
	})
	s.endpoint.InjectInbound(netProto, pkt)
	pkt.DecRef()
}

func (s *connectIPStack) receiveLoop(ctx context.Context, recvFn func(context.Context) ([]byte, error)) error {
	for {
		dgram, err := recvFn(ctx)
		if err != nil {
			return fmt.Errorf("receive connect-ip datagram: %w", err)
		}
		s.handleInboundDatagram(dgram)
	}
}

func (s *connectIPStack) injectPacketTooBig(ver byte, orig []byte, mtu uint32) {
	switch ver {
	case 4:
		if len(orig) < header.IPv4MinimumSize || mtu < 68 {
			return
		}
		ihl := int(orig[0]&0x0f) * 4
		quoteLen := min(len(orig), ihl+8)
		icmpLen := header.ICMPv4MinimumSize + quoteLen
		totalLen := header.IPv4MinimumSize + icmpLen

		buf := make([]byte, totalLen)
		buf[0] = 0x45
		binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
		buf[8] = 64
		buf[9] = uint8(header.ICMPv4ProtocolNumber)
		copy(buf[12:16], orig[16:20])
		copy(buf[16:20], orig[12:16])
		binary.BigEndian.PutUint16(buf[10:12], ^checksum.Checksum(buf[:header.IPv4MinimumSize], 0))

		ic := buf[header.IPv4MinimumSize:]
		ic[0] = uint8(header.ICMPv4DstUnreachable)
		ic[1] = uint8(header.ICMPv4FragmentationNeeded)
		binary.BigEndian.PutUint16(ic[6:8], uint16(min(mtu, 65535)))
		copy(ic[header.ICMPv4MinimumSize:], orig[:quoteLen])
		binary.BigEndian.PutUint16(ic[2:4], ^checksum.Checksum(ic, 0))

		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf)})
		s.endpoint.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()

	case 6:
		if len(orig) < header.IPv6MinimumSize || mtu < header.IPv6MinimumMTU {
			return
		}
		maxQuote := header.IPv6MinimumMTU - header.IPv6MinimumSize - header.ICMPv6PacketTooBigMinimumSize
		quoteLen := min(len(orig), maxQuote)
		icmpLen := header.ICMPv6PacketTooBigMinimumSize + quoteLen
		totalLen := header.IPv6MinimumSize + icmpLen

		buf := make([]byte, totalLen)
		buf[0] = 0x60
		binary.BigEndian.PutUint16(buf[4:6], uint16(icmpLen))
		buf[6] = uint8(header.ICMPv6ProtocolNumber)
		buf[7] = 64
		copy(buf[8:24], orig[24:40])
		copy(buf[24:40], orig[8:24])

		ic := buf[header.IPv6MinimumSize:]
		ic[0] = uint8(header.ICMPv6PacketTooBig)
		ic[1] = 0
		binary.BigEndian.PutUint32(ic[4:8], mtu)
		copy(ic[header.ICMPv6PacketTooBigMinimumSize:], orig[:quoteLen])
		pseudo := header.PseudoHeaderChecksum(
			header.ICMPv6ProtocolNumber,
			tcpip.AddrFromSlice(buf[8:24]),
			tcpip.AddrFromSlice(buf[24:40]),
			uint16(icmpLen),
		)
		binary.BigEndian.PutUint16(ic[2:4], ^checksum.Checksum(ic, pseudo))

		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf)})
		s.endpoint.InjectInbound(ipv6.ProtocolNumber, pkt)
		pkt.DecRef()
	}
}
