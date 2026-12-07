//go:build tunnel && pcap

package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func linkBackendSupported() bool { return true }

type pcapNeighbor struct {
	mac     net.HardwareAddr
	expires time.Time
}

type pcapRouteCache struct {
	nextHop netip.Addr
	expires time.Time
}

type pcapLink struct {
	handle      *pcap.Handle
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
	frameMu    sync.Mutex
	neighborMu sync.Mutex
	neighbors  map[netip.Addr]pcapNeighbor
	pending    map[netip.Addr]bool
	routes     map[netip.Addr]pcapRouteCache
	notified   chan struct{}
}

func resolvePcapDeviceName(ifaceName string, local netip.Addr) (string, error) {
	if runtime.GOOS != "windows" {
		return ifaceName, nil
	}
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return "", fmt.Errorf("pcap list devices: %w", err)
	}
	localSlice := local.AsSlice()
	for _, dev := range devs {
		for _, a := range dev.Addresses {
			if ip4 := a.IP.To4(); ip4 != nil && bytes.Equal(ip4, localSlice) {
				return dev.Name, nil
			}
		}
	}
	return "", fmt.Errorf("pcap device not found for %s (%s)", ifaceName, local)
}

func openProtocol41Link(local, peer netip.Addr, device string) (PacketLink, error) {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return nil, fmt.Errorf("lookup device %s: %w", device, err)
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || !validEthernetMAC(iface.HardwareAddr) {
		return nil, fmt.Errorf("pcap protocol 41 requires an active Ethernet device, got %s", device)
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

	pcapDev, err := resolvePcapDeviceName(device, local)
	if err != nil {
		return nil, err
	}

	inactive, err := pcap.NewInactiveHandle(pcapDev)
	if err != nil {
		return nil, fmt.Errorf("pcap init %s: %w", pcapDev, err)
	}
	defer inactive.CleanUp()

	if err := inactive.SetSnapLen(65535); err != nil {
		return nil, fmt.Errorf("pcap set snaplen: %w", err)
	}
	if err := inactive.SetPromisc(false); err != nil {
		return nil, fmt.Errorf("pcap set promisc: %w", err)
	}
	if err := inactive.SetTimeout(100 * time.Millisecond); err != nil {
		return nil, fmt.Errorf("pcap set timeout: %w", err)
	}
	_ = inactive.SetImmediateMode(true)

	handle, err := inactive.Activate()
	if err != nil {
		return nil, fmt.Errorf("pcap activate %s: %w", pcapDev, err)
	}
	if handle.LinkType() != layers.LinkTypeEthernet {
		handle.Close()
		return nil, fmt.Errorf("pcap device %s has unsupported link type %s (expected Ethernet)", device, handle.LinkType())
	}
	filter := pcapProtocol41Filter(local, peer, iface.HardwareAddr)
	if err := handle.SetBPFFilter(filter); err != nil {
		handle.Close()
		return nil, fmt.Errorf("pcap set BPF filter: %w", err)
	}

	l := &pcapLink{
		handle:      handle,
		iface:       *iface,
		local:       local,
		peer:        peer,
		prefixes:    prefixes,
		reassembler: newIPv4Reassembler(local, peer),
		incoming:    make(chan []byte, 1024),
		done:        make(chan struct{}),
		neighbors:   make(map[netip.Addr]pcapNeighbor),
		pending:     make(map[netip.Addr]bool),
		routes:      make(map[netip.Addr]pcapRouteCache),
		notified:    make(chan struct{}, 1),
	}
	l.worker.Add(1)
	go l.receiveLoop()
	return l, nil
}

func (l *pcapLink) stop(err error) {
	l.stopOnce.Do(func() {
		if err == nil {
			err = net.ErrClosed
		}
		l.closeErr = err
		close(l.done)
	})
}

func (l *pcapLink) closedError() error {
	<-l.done
	return l.closeErr
}

func (l *pcapLink) receiveLoop() {
	defer l.worker.Done()
	for {
		select {
		case <-l.done:
			return
		default:
		}
		frame, _, err := l.handle.ReadPacketData()
		if err != nil {
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				continue
			}
			l.stop(err)
			return
		}
		l.handleFrame(frame)
	}
}

func (l *pcapLink) handleFrame(frame []byte) {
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

func (l *pcapLink) handleARP(frame []byte) {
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
	if l.pending[source] {
		if len(l.neighbors) >= 1024 {
			clear(l.neighbors)
		}
		l.neighbors[source] = pcapNeighbor{
			mac:     net.HardwareAddr(bytes.Clone(arp[8:14])),
			expires: time.Now().Add(30 * time.Second),
		}
		select {
		case l.notified <- struct{}{}:
		default:
		}
	}
	l.neighborMu.Unlock()
}

func (l *pcapLink) sendFrame(frame []byte) error {
	l.frameMu.Lock()
	defer l.frameMu.Unlock()
	select {
	case <-l.done:
		return l.closedError()
	default:
	}
	if err := l.handle.WritePacketData(frame); err != nil {
		l.stop(err)
		return err
	}
	return nil
}

func (l *pcapLink) resolveNeighbor(target netip.Addr) (net.HardwareAddr, error) {
	l.neighborMu.Lock()
	if entry, ok := l.neighbors[target]; ok && time.Now().Before(entry.expires) {
		l.neighborMu.Unlock()
		return entry.mac, nil
	}
	l.pending[target] = true
	l.neighborMu.Unlock()
	defer func() {
		l.neighborMu.Lock()
		delete(l.pending, target)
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
		case <-l.notified:
		}
	}
}

func (l *pcapLink) nextHopFor(dst netip.Addr) (netip.Addr, error) {
	for _, prefix := range l.prefixes {
		if prefix.Contains(dst) {
			return dst, nil
		}
	}
	if cached, ok := l.routes[dst]; ok && time.Now().Before(cached.expires) {
		return cached.nextHop, nil
	}
	next, err := lookupIPv4NextHop(&l.iface, dst)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(l.routes) >= 1024 {
		clear(l.routes)
	}
	l.routes[dst] = pcapRouteCache{nextHop: next, expires: time.Now().Add(3 * time.Second)}
	return next, nil
}

func (l *pcapLink) ReadPacket(buf []byte) (int, error) {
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

func (l *pcapLink) WritePacket(packet []byte) error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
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
		return fmt.Errorf("invalid outbound pcap Protocol 41 endpoints")
	}

	nextHop, err := l.nextHopFor(dst)
	if err != nil {
		return &DeliveryError{Err: fmt.Errorf("pcap route to %s: %w", dst, err)}
	}
	if !nextHop.Is4() || !nextHop.IsGlobalUnicast() || nextHop == l.local {
		return &DeliveryError{Err: fmt.Errorf("pcap invalid next hop %s for %s", nextHop, dst)}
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

	frags, err := fragmentIPv4Packet(packet, l.iface.MTU)
	if err != nil {
		return err
	}
	for _, frag := range frags {
		if err := l.sendFrame(buildEthernetIPv4Frame(frag, l.iface.HardwareAddr, dstMAC)); err != nil {
			return err
		}
	}
	return nil
}

func (l *pcapLink) Close() error {
	l.closeOnce.Do(func() {
		l.stop(nil)
		l.worker.Wait()
		l.frameMu.Lock()
		l.handle.Close()
		l.frameMu.Unlock()
	})
	return nil
}
