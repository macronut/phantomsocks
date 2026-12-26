//go:build tunnel

package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/macronut/phantomsocks/internal/packet"
)

const (
	ipv4Protocol = 41
	ipv4Header   = 20
	nicID        = 1

	defaultMTU = 1280
	minMTU     = 1280
	maxMTU     = 1480

	// RFC 3168 / RFC 6040 ECN codepoints.
	ecnNotECT byte = 0
	ecnECT1   byte = 1
	ecnECT0   byte = 2
	ecnCE     byte = 3
)

func isTunnelIPv6(ip netip.Addr) bool {
	return ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && ip.Zone() == ""
}

// ParseTunnelIPv6 parses an IPv6 address or CIDR string for use as a tunnel endpoint address.
func ParseTunnelIPv6(text string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(text)
	if err != nil {
		prefix, prefixErr := netip.ParsePrefix(text)
		if prefixErr != nil {
			return netip.Addr{}, fmt.Errorf("invalid ip6addr %q: require an IPv6 address or CIDR", text)
		}
		ip = prefix.Addr()
	}
	if !isTunnelIPv6(ip) {
		return netip.Addr{}, fmt.Errorf("invalid ip6addr %q: require an unscoped global unicast IPv6 address", text)
	}
	return ip, nil
}

func temporaryRouteError(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) ||
		errors.Is(err, syscall.ENODEV)
}

// Stack is a userspace IPv6 TCP/UDP/ICMPv6 netstack instance encapsulated in IPv4 Protocol 41.
type Stack struct {
	ipv4      netip.Addr
	peer4     netip.Addr
	ipv6      netip.Addr
	mtu       int
	link      PacketLink
	stack     *stack.Stack
	endpoint  *channel.Endpoint
	sixToFour *SixToFourConfig

	sendMu  sync.Mutex
	sendID  uint16
	sendBuf []byte

	tfo tfoState
}

// NewStack initializes a gVisor IPv6 netstack backed by link.
func NewStack(local4, peer4, local6 netip.Addr, mtu int, link PacketLink, sixToFour *SixToFourConfig) (*Stack, error) {
	if mtu == 0 {
		mtu = defaultMTU
	}
	if mtu < minMTU || mtu > maxMTU {
		return nil, fmt.Errorf("tunnel MTU %d out of range [%d, %d]", mtu, minMTU, maxMTU)
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6},
		HandleLocal:        true,
	})
	s.SetNFTables(tcpHandshakeObserver{})
	s.SetNFTablesConfigured(true)
	ep := channel.New(1024, uint32(mtu), "")
	t := &Stack{
		ipv4:      local4,
		peer4:     peer4,
		ipv6:      local6,
		mtu:       mtu,
		link:      link,
		stack:     s,
		endpoint:  ep,
		sixToFour: sixToFour,
		sendID:    uint16(rand.Uint32()),
	}

	cc := tcpip.CongestionControlOption("cubic")
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc); err != nil {
		t.CloseStack()
		return nil, fmt.Errorf("configure TCP congestion control: %s", err)
	}
	if err := s.CreateNIC(nicID, ep); err != nil {
		t.CloseStack()
		return nil, fmt.Errorf("create IPv6 NIC: %s", err)
	}
	addr := tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(local6, local6.BitLen()),
	}
	if err := s.AddProtocolAddress(nicID, addr, stack.AddressProperties{}); err != nil {
		t.CloseStack()
		return nil, fmt.Errorf("add tunnel IPv6 address %s: %s", local6, err)
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	return t, nil
}

// IPv4 returns the outer local IPv4 address.
func (t *Stack) IPv4() netip.Addr { return t.ipv4 }

// IPv6 returns the inner tunnel IPv6 address.
func (t *Stack) IPv6() netip.Addr { return t.ipv6 }

// CloseStack stops the netstack and waits for its workers to exit.
func (t *Stack) CloseStack() {
	t.stack.Close()
	t.endpoint.Close()
	t.stack.Wait()
}

// DialTCP opens a userspace IPv6 TCP connection through the tunnel.
func (t *Stack) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	conn, _, err := t.dialTCP(ctx, addr, packet.DialConfig{}, false)
	return conn, err
}

// DialTCPWithSender opens a userspace IPv6 TCP connection through the tunnel and
// returns a packet.PacketSender bound to the connection's negotiated TCP state.
func (t *Stack) DialTCPWithSender(ctx context.Context, addr netip.AddrPort, cfg packet.DialConfig) (net.Conn, packet.PacketSender, error) {
	return t.dialTCP(ctx, addr, cfg, true)
}

func (t *Stack) dialTCP(ctx context.Context, addr netip.AddrPort, cfg packet.DialConfig, captureHandshake bool) (net.Conn, packet.PacketSender, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	ip := addr.Addr()
	if !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
		return nil, nil, fmt.Errorf("tunnel requires an IPv6 destination, got %s", ip)
	}
	if t.sixToFour != nil {
		if _, err := t.sixToFour.Destination(ip); err != nil {
			return nil, nil, err
		}
	}

	var queue waiter.Queue
	ep, err := t.stack.NewEndpoint(tcp.ProtocolNumber, ipv6.ProtocolNumber, &queue)
	if err != nil {
		return nil, nil, fmt.Errorf("create TCP endpoint: %s", err)
	}

	if cfg.TCPHint&packet.TCPHintKeepAlive != 0 {
		ep.SocketOptions().SetKeepAlive(true)
	}
	if cfg.TCPHint&(packet.TCPHintFrag|packet.TCPHintInject|packet.TCPHintReverse|packet.TCPHintRandFlow) != 0 {
		// Disable Nagle's algorithm so fragmented writes leave as distinct TCP segments.
		ep.SocketOptions().SetDelayOption(false)
	}

	var capture *tcpHandshakeCapture
	if captureHandshake || cfg.TCPHint&(packet.TCPHintSYNX2|packet.TCPHintRandFlow) != 0 {
		capture = &tcpHandshakeCapture{
			stack:    t,
			endpoint: ep,
			synx2:    cfg.TCPHint&packet.TCPHintSYNX2 != 0,
			randFlow: cfg.TCPHint&packet.TCPHintRandFlow != 0,
		}
		ep.SetOwner(capture)
	}

	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents)
	queue.EventRegister(&entry)
	defer queue.EventUnregister(&entry)

	err = ep.Connect(tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(ip.AsSlice()),
		Port: addr.Port(),
	})
	if _, connecting := err.(*tcpip.ErrConnectStarted); connecting {
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, nil, ctx.Err()
		case <-ready:
		}
		err = ep.LastError()
	}
	if err != nil {
		ep.Close()
		return nil, nil, fmt.Errorf("connect TCP to %s: %s", addr, err)
	}

	var sender packet.PacketSender
	if captureHandshake && capture != nil {
		sender = newTunnelPacketSender(t, capture, capture.result.Load(), cfg.MaxTTL)
	}
	return gonet.NewTCPConn(&queue, ep), sender, nil
}

// DialUDP opens a connected userspace IPv6 UDP socket through the tunnel.
// The returned connection implements netutil.UDPTTLWriter for per-datagram Hop Limit overrides.
func (t *Stack) DialUDP(addr netip.AddrPort) (net.Conn, error) {
	ip := addr.Addr()
	if !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
		return nil, fmt.Errorf("tunnel requires an IPv6 destination, got %s", ip)
	}
	if t.sixToFour != nil {
		if _, err := t.sixToFour.Destination(ip); err != nil {
			return nil, err
		}
	}
	uconn, err := gonet.DialUDP(
		t.stack,
		&tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(t.ipv6.AsSlice())},
		&tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: addr.Port()},
		ipv6.ProtocolNumber,
	)
	if err != nil {
		return nil, err
	}
	var localPort uint16
	if la, ok := uconn.LocalAddr().(*net.UDPAddr); ok && la != nil {
		localPort = uint16(la.Port)
	}
	return &tunnelUDPConn{
		UDPConn: uconn,
		stack:   t,
		local:   netip.AddrPortFrom(t.ipv6, localPort),
		remote:  addr,
	}, nil
}

// ListenTCP opens a userspace IPv6 TCP listener on the tunnel address (used in tests and future features).
func (t *Stack) ListenTCP(port uint16) (net.Listener, error) {
	return gonet.ListenTCP(t.stack, tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(t.ipv6.AsSlice()),
		Port: port,
	}, ipv6.ProtocolNumber)
}

// ListenUDP opens a userspace IPv6 UDP PacketConn on the tunnel address (used in tests and future features).
func (t *Stack) ListenUDP(port uint16) (net.PacketConn, error) {
	return gonet.DialUDP(t.stack, &tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(t.ipv6.AsSlice()),
		Port: port,
	}, nil, ipv6.ProtocolNumber)
}

// Run pumps inbound and outbound Protocol 41 packets until ctx is canceled or the link fails.
func (t *Stack) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, 2)
	go func() { results <- t.receive() }()
	go func() { results <- t.send(ctx) }()
	select {
	case err := <-results:
		cancel()
		_ = t.link.Close()
		<-results
		return err
	case <-ctx.Done():
		_ = t.link.Close()
		<-results
		<-results
		return nil
	}
}

func (t *Stack) receive() error {
	buf := make([]byte, 65535)
	for {
		n, err := t.link.ReadPacket(buf)
		if err != nil {
			return fmt.Errorf("receive tunnel packet: %w", err)
		}
		var payload []byte
		if t.sixToFour != nil {
			payload = t.sixToFour.Decapsulate(buf[:n])
		} else {
			payload = Decapsulate(buf[:n], t.peer4, t.ipv4)
		}
		if payload == nil || netip.AddrFrom16([16]byte(payload[24:40])) != t.ipv6 {
			continue
		}
		if packets, handled := t.processInboundTFO(payload); handled {
			for _, p := range packets {
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(p),
				})
				t.endpoint.InjectInbound(ipv6.ProtocolNumber, pkt)
				pkt.DecRef()
			}
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(payload),
		})
		t.endpoint.InjectInbound(ipv6.ProtocolNumber, pkt)
		pkt.DecRef()
	}
}

func (t *Stack) send(ctx context.Context) error {
	for ctx.Err() == nil {
		pkt := t.endpoint.ReadContext(ctx)
		if pkt == nil {
			return nil
		}
		view := pkt.ToView()
		raw := view.AsSlice()
		if t.sixToFour != nil {
			if _, err := t.PacketDestination(raw); err != nil {
				view.Release()
				pkt.DecRef()
				continue
			}
		}
		var err error
		if packets, handled := t.processOutboundTFO(raw); handled {
			if len(packets) > 0 {
				err = t.WriteIPv6Packets(packets...)
			}
		} else {
			err = t.WriteIPv6Packets(raw)
		}
		view.Release()
		pkt.DecRef()
		if err != nil {
			if _, ok := errors.AsType[*DeliveryError](err); ok {
				slog.Warn("tunnel packet delivery failed", "err", err)
				continue
			}
			if t.sixToFour != nil && temporaryRouteError(err) {
				continue
			}
			return fmt.Errorf("send tunnel packet: %w", err)
		}
	}
	return nil
}

// PacketDestination returns the outer IPv4 destination for an inner IPv6 packet.
func (t *Stack) PacketDestination(payload []byte) (netip.Addr, error) {
	if t.sixToFour != nil {
		return t.sixToFour.PacketDestination(payload)
	}
	return t.peer4, nil
}

// WriteIPv6Packets encapsulates and transmits one or more inner IPv6 packets synchronously.
func (t *Stack) WriteIPv6Packets(packets ...[]byte) error {
	t.sendMu.Lock()
	defer t.sendMu.Unlock()
	for _, payload := range packets {
		peer, err := t.PacketDestination(payload)
		if err != nil {
			return err
		}
		t.sendID++
		raw := Encapsulate(t.sendBuf[:0], payload, t.ipv4, peer, t.sendID)
		t.sendBuf = raw[:0]
		if err := t.link.WritePacket(raw); err != nil {
			return err
		}
	}
	return nil
}

// Encapsulate wraps an inner IPv6 packet in a 20-byte IPv4 Protocol 41 header.
func Encapsulate(buf, payload []byte, source, destination netip.Addr, id uint16) []byte {
	packet := append(buf[:0], make([]byte, ipv4Header)...)
	packet = append(packet, payload...)
	packet[0] = 0x45
	// Copy inner IPv6 Traffic Class (DSCP + ECN) to outer IPv4 TOS.
	packet[1] = (payload[0]&0x0f)<<4 | payload[1]>>4
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	binary.BigEndian.PutUint16(packet[4:], id)
	packet[8] = 64
	packet[9] = ipv4Protocol
	copy(packet[12:16], source.AsSlice())
	copy(packet[16:20], destination.AsSlice())
	binary.BigEndian.PutUint16(packet[10:], ^checksum.Checksum(packet[:ipv4Header], 0))
	return packet
}

// Decapsulate validates an outer IPv4 Protocol 41 packet matching source/destination
// and returns the inner IPv6 payload with RFC 6040 ECN propagation applied.
func Decapsulate(packet []byte, source, destination netip.Addr) []byte {
	if len(packet) < ipv4Header || packet[0]>>4 != 4 || packet[9] != ipv4Protocol {
		return nil
	}
	headerSize := int(packet[0]&0x0f) * 4
	size := int(binary.BigEndian.Uint16(packet[2:4]))
	if headerSize < ipv4Header || size > len(packet) || size < headerSize+40 ||
		binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 ||
		netip.AddrFrom4([4]byte(packet[12:16])) != source ||
		netip.AddrFrom4([4]byte(packet[16:20])) != destination {
		return nil
	}
	payload := packet[headerSize:size]
	if payload[0]>>4 != 6 || len(payload) != 40+int(binary.BigEndian.Uint16(payload[4:6])) {
		return nil
	}
	// Preserve congestion notification from the outer header per RFC 6040.
	outerECN, innerECN := packet[1]&3, (payload[1]>>4)&3
	switch {
	case outerECN == ecnCE:
		if innerECN == ecnNotECT {
			return nil
		}
		payload[1] |= ecnCE << 4
	case outerECN == ecnECT1 && innerECN == ecnECT0:
		payload[1] = (payload[1] &^ (ecnCE << 4)) | (ecnECT1 << 4)
	}
	return payload
}
