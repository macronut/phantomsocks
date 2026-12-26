//go:build tunnel && (pcap || bpf)

package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

func linkBackendSupported() bool { return true }

var errL2ReadTimeout = errors.New("l2 read timeout")

type l2FrameConn interface {
	ReadFrames(onFrame func([]byte)) error
	WriteFrame(frame []byte) error
	Close() error
}

type l2Neighbor struct {
	mac     net.HardwareAddr
	expires time.Time
}

type l2RouteCache struct {
	nextHop netip.Addr
	expires time.Time
}

type l2Protocol41Link struct {
	conn        l2FrameConn
	iface       net.Interface
	local, peer netip.Addr
	prefixes    []netip.Prefix
	reassembler *ipv4Reassembler

	incoming  chan []byte
	done      chan struct{}
	stopOnce  sync.Once
	closeOnce sync.Once
	closeErr  error
	worker    sync.WaitGroup

	writeMu    sync.Mutex
	frameBuf   []byte
	frameMu    sync.Mutex
	routeMu    sync.Mutex
	neighborMu sync.Mutex
	neighbors  map[netip.Addr]l2Neighbor
	pending    map[netip.Addr]int
	routes     map[netip.Addr]l2RouteCache
	notified   chan struct{}
}

func openL2Protocol41Link(
	local, peer netip.Addr,
	device string,
	backendName string,
	openConn func(iface *net.Interface) (l2FrameConn, error),
) (PacketLink, error) {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return nil, fmt.Errorf("lookup device %s: %w", device, err)
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || !validEthernetMAC(iface.HardwareAddr) {
		return nil, fmt.Errorf("%s protocol 41 requires an active Ethernet device, got %s", backendName, device)
	}
	if iface.MTU < ipv4Header+40 {
		return nil, fmt.Errorf("device %s MTU %d too small", device, iface.MTU)
	}

	var prefixes []netip.Prefix
	if addrs, err := iface.Addrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap().Is4() {
				prefixes = append(prefixes, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
			}
		}
	}

	conn, err := openConn(iface)
	if err != nil {
		return nil, err
	}

	l := &l2Protocol41Link{
		conn:        conn,
		iface:       *iface,
		local:       local,
		peer:        peer,
		prefixes:    prefixes,
		reassembler: newIPv4Reassembler(local, peer),
		incoming:    make(chan []byte, 1024),
		done:        make(chan struct{}),
		neighbors:   make(map[netip.Addr]l2Neighbor),
		pending:     make(map[netip.Addr]int),
		routes:      make(map[netip.Addr]l2RouteCache),
		notified:    make(chan struct{}),
	}
	l.worker.Go(l.receiveLoop)
	return l, nil
}

func (l *l2Protocol41Link) stop(err error) {
	l.stopOnce.Do(func() {
		if err == nil {
			err = net.ErrClosed
		}
		l.closeErr = err
		close(l.done)
	})
}

func (l *l2Protocol41Link) closedError() error {
	<-l.done
	return l.closeErr
}

func (l *l2Protocol41Link) receiveLoop() {
	for {
		select {
		case <-l.done:
			return
		default:
		}
		if err := l.conn.ReadFrames(l.handleFrame); err != nil {
			if errors.Is(err, errL2ReadTimeout) {
				continue
			}
			l.stop(err)
			return
		}
	}
}

func (l *l2Protocol41Link) handleFrame(frame []byte) {
	if len(frame) < ethHeaderLen || !validEthernetMAC(frame[6:12]) || bytes.Equal(frame[6:12], l.iface.HardwareAddr) {
		return
	}
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case etherTypeARP:
		l.handleARP(frame)
	case etherTypeIPv4:
		if !bytes.Equal(frame[0:6], l.iface.HardwareAddr) {
			return
		}
		ip4 := extractEthernetIPv4(frame)
		if ip4 == nil {
			return
		}
		complete := l.reassembler.accept(ip4, time.Now())
		if complete == nil {
			return
		}
		select {
		case <-l.done:
		case l.incoming <- bytes.Clone(complete):
		default:
		}
	}
}

func (l *l2Protocol41Link) handleARP(frame []byte) {
	if len(frame) < ethARPLen {
		return
	}
	arp := frame[ethHeaderLen:ethARPLen]
	if binary.BigEndian.Uint16(arp[0:2]) != arpHTYPEEthernet || binary.BigEndian.Uint16(arp[2:4]) != etherTypeIPv4 ||
		arp[4] != 6 || arp[5] != 4 || !bytes.Equal(arp[8:14], frame[6:12]) {
		return
	}
	// Only learn from ARP replies addressed to our local IPv4/MAC; let the host OS answer ARP requests.
	if binary.BigEndian.Uint16(arp[6:8]) != arpOpReply {
		return
	}
	source := netip.AddrFrom4([4]byte(arp[14:18]))
	target := netip.AddrFrom4([4]byte(arp[24:28]))
	if target != l.local || !bytes.Equal(arp[18:24], l.iface.HardwareAddr) || !bytes.Equal(frame[0:6], l.iface.HardwareAddr) || !source.IsGlobalUnicast() {
		return
	}
	l.neighborMu.Lock()
	if l.pending[source] > 0 {
		if len(l.neighbors) >= 1024 {
			clear(l.neighbors)
		}
		l.neighbors[source] = l2Neighbor{
			mac:     net.HardwareAddr(bytes.Clone(arp[8:14])),
			expires: time.Now().Add(30 * time.Second),
		}
		close(l.notified)
		l.notified = make(chan struct{})
	}
	l.neighborMu.Unlock()
}

func (l *l2Protocol41Link) sendFrame(frame []byte) error {
	l.frameMu.Lock()
	defer l.frameMu.Unlock()
	select {
	case <-l.done:
		return l.closedError()
	default:
	}
	if err := l.conn.WriteFrame(frame); err != nil {
		l.stop(err)
		return err
	}
	return nil
}

func (l *l2Protocol41Link) resolveNeighbor(target netip.Addr) (net.HardwareAddr, error) {
	l.neighborMu.Lock()
	if entry, ok := l.neighbors[target]; ok && time.Now().Before(entry.expires) {
		l.neighborMu.Unlock()
		return entry.mac, nil
	}
	l.pending[target]++
	l.neighborMu.Unlock()
	defer func() {
		l.neighborMu.Lock()
		if l.pending[target] <= 1 {
			delete(l.pending, target)
		} else {
			l.pending[target]--
		}
		l.neighborMu.Unlock()
	}()

	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	retry := time.NewTicker(time.Second)
	defer retry.Stop()
	probe := true
	for {
		l.neighborMu.Lock()
		entry, ok := l.neighbors[target]
		wait := l.notified
		l.neighborMu.Unlock()
		if ok && time.Now().Before(entry.expires) {
			return entry.mac, nil
		}
		if probe {
			if err := l.sendFrame(buildARPRequestFrame(l.local, target, l.iface.HardwareAddr)); err != nil {
				return nil, err
			}
			probe = false
		}
		select {
		case <-l.done:
			return nil, l.closedError()
		case <-timer.C:
			return nil, fmt.Errorf("ARP neighbor %s did not respond on %s", target, l.iface.Name)
		case <-retry.C:
			probe = true
		case <-wait:
		}
	}
}

func (l *l2Protocol41Link) nextHopFor(dst netip.Addr) (netip.Addr, error) {
	for _, prefix := range l.prefixes {
		if prefix.Contains(dst) {
			return dst, nil
		}
	}
	now := time.Now()
	l.routeMu.Lock()
	if cached, ok := l.routes[dst]; ok && now.Before(cached.expires) {
		l.routeMu.Unlock()
		return cached.nextHop, nil
	}
	l.routeMu.Unlock()

	next, err := lookupIPv4NextHop(&l.iface, dst)
	if err != nil {
		return netip.Addr{}, err
	}
	l.routeMu.Lock()
	if len(l.routes) >= 1024 {
		clear(l.routes)
	}
	l.routes[dst] = l2RouteCache{nextHop: next, expires: time.Now().Add(15 * time.Second)}
	l.routeMu.Unlock()
	return next, nil
}

func (l *l2Protocol41Link) ReadPacket(buf []byte) (int, error) {
	select {
	case <-l.done:
		return 0, l.closedError()
	case packet := <-l.incoming:
		if len(packet) > len(buf) {
			return 0, io.ErrShortBuffer
		}
		return copy(buf, packet), nil
	}
}

func (l *l2Protocol41Link) writeEthernetIPv4Locked(pkt []byte, dstMAC net.HardwareAddr) error {
	frameLen := max(ethMinFrameLen, ethHeaderLen+len(pkt))
	if cap(l.frameBuf) < frameLen {
		l.frameBuf = make([]byte, frameLen)
	}
	frame := l.frameBuf[:frameLen]
	copy(frame[0:6], dstMAC)
	copy(frame[6:12], l.iface.HardwareAddr)
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv4)
	copy(frame[ethHeaderLen:], pkt)
	if padStart := ethHeaderLen + len(pkt); padStart < frameLen {
		clear(frame[padStart:])
	}
	return l.sendFrame(frame)
}

func (l *l2Protocol41Link) WritePacket(packet []byte) error {
	select {
	case <-l.done:
		return l.closedError()
	default:
	}

	if len(packet) < ipv4Header {
		return fmt.Errorf("short outer IPv4 packet")
	}
	src := netip.AddrFrom4([4]byte(packet[12:16]))
	dst := netip.AddrFrom4([4]byte(packet[16:20]))
	if src != l.local || (l.peer.IsValid() && dst != l.peer) {
		return fmt.Errorf("invalid outbound Protocol 41 endpoints")
	}

	nextHop, err := l.nextHopFor(dst)
	if err != nil {
		return &DeliveryError{Err: fmt.Errorf("route to %s: %w", dst, err)}
	}
	if !nextHop.Is4() || !nextHop.IsGlobalUnicast() || nextHop == l.local {
		return &DeliveryError{Err: fmt.Errorf("invalid next hop %s for %s", nextHop, dst)}
	}

	dstMAC, err := l.resolveNeighbor(nextHop)
	if err != nil {
		select {
		case <-l.done:
			return l.closedError()
		default:
			return &DeliveryError{Err: err}
		}
	}

	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if len(packet) <= l.iface.MTU && packet[0] == 0x45 && packet[9] == 41 &&
		int(binary.BigEndian.Uint16(packet[2:4])) == len(packet) &&
		binary.BigEndian.Uint16(packet[6:8])&ipv4FragMask == 0 {
		return l.writeEthernetIPv4Locked(packet, dstMAC)
	}

	frags, err := fragmentIPv4Packet(packet, l.iface.MTU)
	if err != nil {
		return err
	}
	for _, frag := range frags {
		if err := l.writeEthernetIPv4Locked(frag, dstMAC); err != nil {
			return err
		}
	}
	return nil
}

func (l *l2Protocol41Link) Close() error {
	l.closeOnce.Do(func() {
		l.stop(nil)
		l.worker.Wait()
		l.frameMu.Lock()
		_ = l.conn.Close()
		l.frameMu.Unlock()
	})
	return nil
}
