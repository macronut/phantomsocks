//go:build pcap || windivert || ((linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf)

package packet

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const handshakeWaitTimeout = time.Second

// handshakeKey uniquely identifies an active outbound TCP handshake on the host
// without heap allocations during packet inspection.
type handshakeKey struct {
	remoteIP   netip.Addr
	remotePort uint16
	localPort  uint16
}

func makeHandshakeKey(remoteIP net.IP, remotePort, localPort uint16) (handshakeKey, bool) {
	addr, ok := netip.AddrFromSlice(remoteIP)
	if !ok {
		return handshakeKey{}, false
	}
	return handshakeKey{
		remoteIP:   addr.Unmap(),
		remotePort: remotePort,
		localPort:  localPort,
	}, true
}

type handshakeWaiter struct {
	mu              sync.Mutex
	hint            uint32
	tfoPayload      []byte
	tfoOrigSeq      uint32
	tfoSentLen      uint32
	tfoHasOrig      bool
	tfoCookieRcv    bool
	tfoAccepted     bool
	tfoRejected     bool
	clientWin       uint16
	clientFlowLabel uint32
	synx2Sent       bool
	abortFn         func()
	ch              chan *ConnectionInfo
}

func (w *handshakeWaiter) setAbort(fn func()) {
	w.mu.Lock()
	w.abortFn = fn
	rejected := w.tfoRejected
	w.mu.Unlock()
	if rejected && fn != nil {
		fn()
	}
}

// recordSYN records an outbound SYN observed for this handshake.
// For TFO handshakes, the original SYN sequence number and payload are preserved across
// kernel SYN retransmissions so retransmitted SYNs maintain consistent TFO semantics.
func (w *handshakeWaiter) recordSYN(seq uint32, window uint16, flowLabel uint32) (hint uint32, doSYNX2 bool, tfoPayload []byte, isTFO bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if window != 0 {
		w.clientWin = window
	}
	if flowLabel != 0 {
		w.clientFlowLabel = flowLabel
	}
	hint = w.hint
	if w.hint&TCPHintTFO != 0 {
		if !w.tfoHasOrig {
			w.tfoOrigSeq = seq
			w.tfoHasOrig = true
		}
		return hint, false, w.tfoPayload, true
	}
	if w.hint&TCPHintSYNX2 != 0 && !w.synx2Sent {
		w.synx2Sent = true
		doSYNX2 = true
	}
	return hint, doSYNX2, nil, false
}

// recordTFOSent records how many payload bytes were injected into the TFO SYN (0 for cookie-request priming).
func (w *handshakeWaiter) recordTFOSent(sentLen uint32) {
	w.mu.Lock()
	w.tfoSentLen = sentLen
	w.mu.Unlock()
}

// evaluateSYNACK verifies an inbound SYN-ACK against the tracked handshake state.
// For TFO handshakes where payload data was sent, acceptance is confirmed only when
// ack == origSynSeq + 1; any mismatch marks TFO rejected and returns abort so the
// caller can update cookie caches before waking the dialer.
func (w *handshakeWaiter) evaluateSYNACK(ack uint32, cookieReceived bool) (hint uint32, clientWin uint16, clientFlowLabel uint32, accepted, rejected bool, abort func()) {
	w.mu.Lock()
	defer w.mu.Unlock()

	clientWin = w.clientWin
	if clientWin == 0 {
		clientWin = defaultTCPWindow
	}
	clientFlowLabel = w.clientFlowLabel
	hint = w.hint
	if cookieReceived {
		w.tfoCookieRcv = true
	}
	if w.hint&TCPHintTFO != 0 && w.tfoSentLen > 0 && w.tfoHasOrig {
		if ack == w.tfoOrigSeq+1 {
			w.tfoAccepted = true
			accepted = true
		} else {
			w.tfoAccepted = false
			w.tfoRejected = true
			rejected = true
			abort = w.abortFn
		}
	}
	return hint, clientWin, clientFlowLabel, accepted, rejected, abort
}

func (w *handshakeWaiter) tfoOutcome() (accepted, rejected, cookieReceived bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.tfoAccepted, w.tfoRejected, w.tfoCookieRcv
}

func (w *handshakeWaiter) deliver(info *ConnectionInfo) {
	select {
	case <-w.ch:
	default:
	}
	select {
	case w.ch <- info:
	default:
	}
}

func (w *handshakeWaiter) wait(timeout time.Duration) *ConnectionInfo {
	// Fast path: SYN-ACK usually arrives before connect() returns.
	select {
	case info := <-w.ch:
		return info
	default:
	}
	if timeout <= 0 {
		return nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case info := <-w.ch:
		return info
	case <-timer.C:
		return nil
	}
}

type handshakeTracker struct {
	mu             sync.RWMutex
	waiters        map[handshakeKey]*handshakeWaiter
	activeWaiters  atomic.Int32
	activeMonitors atomic.Int32
}

var handshakes handshakeTracker

func (t *handshakeTracker) addMonitor() {
	t.activeMonitors.Add(1)
}

func (t *handshakeTracker) removeMonitor() {
	t.activeMonitors.Add(-1)
}

func (t *handshakeTracker) hasActiveMonitors() bool {
	return t.activeMonitors.Load() > 0
}

func (t *handshakeTracker) register(raddr *net.TCPAddr, localPort uint16, hint uint32, tfoPayload []byte) (handshakeKey, *handshakeWaiter, bool) {
	if raddr == nil {
		return handshakeKey{}, nil, false
	}
	key, ok := makeHandshakeKey(raddr.IP, uint16(raddr.Port), localPort)
	if !ok {
		return handshakeKey{}, nil, false
	}
	w := &handshakeWaiter{
		hint:       hint,
		tfoPayload: tfoPayload,
		ch:         make(chan *ConnectionInfo, 1),
	}
	t.mu.Lock()
	if t.waiters == nil {
		t.waiters = make(map[handshakeKey]*handshakeWaiter)
	}
	if _, replaced := t.waiters[key]; !replaced {
		t.activeWaiters.Add(1)
	}
	t.waiters[key] = w
	t.mu.Unlock()
	return key, w, true
}

func (t *handshakeTracker) unregister(key handshakeKey, w *handshakeWaiter) {
	if w == nil {
		return
	}
	t.mu.Lock()
	if cur, ok := t.waiters[key]; ok && cur == w {
		delete(t.waiters, key)
		t.activeWaiters.Add(-1)
	}
	t.mu.Unlock()
}

func (t *handshakeTracker) lookup(key handshakeKey) *handshakeWaiter {
	if t.activeWaiters.Load() == 0 {
		return nil
	}
	t.mu.RLock()
	w := t.waiters[key]
	t.mu.RUnlock()
	return w
}

func dialTrackedHandshakeWithWaiter(
	ctx context.Context,
	laddr, raddr *net.TCPAddr,
	cfg DialConfig,
	tfoPayload []byte,
	ensureDevice func(net.IP),
	onWaiter func(*handshakeWaiter),
) (net.Conn, *ConnectionInfo, *handshakeWaiter, error) {
	if raddr == nil || raddr.IP == nil {
		return nil, nil, nil, errors.New("nil remote TCP address")
	}
	if laddr != nil && laddr.IP != nil && ensureDevice != nil {
		ensureDevice(laddr.IP)
	}

	var (
		key    handshakeKey
		waiter *handshakeWaiter
	)
	conn, err := dialTCPPreBind(ctx, laddr, raddr, cfg, func(localPort uint16) {
		key, waiter, _ = handshakes.register(raddr, localPort, cfg.TCPHint, tfoPayload)
		if waiter != nil && onWaiter != nil {
			onWaiter(waiter)
		}
	})
	if waiter != nil {
		defer handshakes.unregister(key, waiter)
	}
	if err != nil {
		return nil, nil, waiter, err
	}

	if ensureDevice != nil {
		if localTCP, ok := conn.LocalAddr().(*net.TCPAddr); ok && localTCP.IP != nil {
			ensureDevice(localTCP.IP)
		}
	}

	if waiter == nil || !handshakes.hasActiveMonitors() {
		return conn, nil, waiter, nil
	}
	return conn, waiter.wait(handshakeWaitTimeout), waiter, nil
}

func dialTrackedHandshake(
	laddr, raddr *net.TCPAddr,
	cfg DialConfig,
	tfoPayload []byte,
	ensureDevice func(net.IP),
) (net.Conn, *ConnectionInfo, error) {
	conn, info, _, err := dialTrackedHandshakeWithWaiter(context.Background(), laddr, raddr, cfg, tfoPayload, ensureDevice, nil)
	return conn, info, err
}

// deviceMonitorSet tracks active per-interface monitor goroutines and prevents duplicates.
type deviceMonitorSet struct {
	mu      sync.Mutex
	devices map[string]struct{}
}

func (s *deviceMonitorSet) tryAdd(device string) bool {
	if device == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.devices == nil {
		s.devices = make(map[string]struct{})
	}
	if _, exists := s.devices[device]; exists {
		return false
	}
	s.devices[device] = struct{}{}
	return true
}

func (s *deviceMonitorSet) remove(device string) {
	s.mu.Lock()
	delete(s.devices, device)
	s.mu.Unlock()
}

type ipIfaceCacheSnapshot struct {
	byIP    map[netip.Addr]string
	expires time.Time
}

var (
	ipIfaceCacheMu   sync.RWMutex
	ipIfaceCacheSnap ipIfaceCacheSnapshot
)

const ipIfaceCacheTTL = 5 * time.Second

func interfaceNameForIP(ip net.IP) string {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return ""
	}
	addr = addr.Unmap()

	now := time.Now()
	ipIfaceCacheMu.RLock()
	if ipIfaceCacheSnap.byIP != nil && now.Before(ipIfaceCacheSnap.expires) {
		name := ipIfaceCacheSnap.byIP[addr]
		ipIfaceCacheMu.RUnlock()
		return name
	}
	ipIfaceCacheMu.RUnlock()

	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	byIP := make(map[netip.Addr]string, len(ifaces)*2)
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if cur, ok := netip.AddrFromSlice(ipNet.IP); ok {
				byIP[cur.Unmap()] = iface.Name
			}
		}
	}

	ipIfaceCacheMu.Lock()
	ipIfaceCacheSnap = ipIfaceCacheSnapshot{
		byIP:    byIP,
		expires: now.Add(ipIfaceCacheTTL),
	}
	ipIfaceCacheMu.Unlock()
	return byIP[addr]
}

// parsedTCPSYN is a stack-allocated view over a captured IPv4/IPv6 TCP SYN or SYN-ACK packet.
// No heap allocations occur until the packet matches an active handshakeWaiter.
type parsedTCPSYN struct {
	isIPv6    bool
	flowLabel uint32
	srcIP     netip.Addr
	dstIP     netip.Addr
	srcPort   uint16
	dstPort   uint16
	seq       uint32
	ack       uint32
	window    uint16
	synAck    bool
	rawTCP    []byte
	tcpOpts   []byte
}

// parseCapturedIPTCP parses a raw IPv4/IPv6 packet containing a TCP SYN or SYN-ACK segment
// without allocating on the heap.
func parseCapturedIPTCP(ipData []byte) (parsedTCPSYN, bool) {
	if len(ipData) < 20 {
		return parsedTCPSYN{}, false
	}

	var pkt parsedTCPSYN
	switch ipData[0] >> 4 {
	case 4:
		ihl := int(ipData[0]&0x0f) * 4
		if ihl < 20 || ihl > len(ipData) {
			return parsedTCPSYN{}, false
		}
		if totalLen := int(binary.BigEndian.Uint16(ipData[2:4])); totalLen >= ihl && totalLen <= len(ipData) {
			ipData = ipData[:totalLen]
		}
		if ipData[9] != 6 || binary.BigEndian.Uint16(ipData[6:8])&0x1fff != 0 {
			return parsedTCPSYN{}, false
		}
		pkt.srcIP = netip.AddrFrom4([4]byte(ipData[12:16]))
		pkt.dstIP = netip.AddrFrom4([4]byte(ipData[16:20]))
		pkt.rawTCP = ipData[ihl:]
	case 6:
		if len(ipData) < 40 || ipData[6] != 6 {
			return parsedTCPSYN{}, false
		}
		if payLen := int(binary.BigEndian.Uint16(ipData[4:6])); 40+payLen <= len(ipData) {
			ipData = ipData[:40+payLen]
		}
		pkt.isIPv6 = true
		pkt.flowLabel = binary.BigEndian.Uint32(ipData[0:4]) & 0x000fffff
		pkt.srcIP = netip.AddrFrom16([16]byte(ipData[8:24]))
		pkt.dstIP = netip.AddrFrom16([16]byte(ipData[24:40]))
		pkt.rawTCP = ipData[40:]
	default:
		return parsedTCPSYN{}, false
	}

	if len(pkt.rawTCP) < 20 {
		return parsedTCPSYN{}, false
	}
	dataOff := int(pkt.rawTCP[12]>>4) * 4
	if dataOff < 20 || dataOff > len(pkt.rawTCP) {
		return parsedTCPSYN{}, false
	}
	flags := pkt.rawTCP[13]
	if flags&0x02 == 0 {
		return parsedTCPSYN{}, false
	}

	pkt.srcPort = binary.BigEndian.Uint16(pkt.rawTCP[0:2])
	pkt.dstPort = binary.BigEndian.Uint16(pkt.rawTCP[2:4])
	pkt.seq = binary.BigEndian.Uint32(pkt.rawTCP[4:8])
	pkt.ack = binary.BigEndian.Uint32(pkt.rawTCP[8:12])
	pkt.window = binary.BigEndian.Uint16(pkt.rawTCP[14:16])
	pkt.synAck = flags&0x10 != 0
	pkt.tcpOpts = pkt.rawTCP[20:dataOff]
	return pkt, true
}

func (p parsedTCPSYN) handshakeKey() handshakeKey {
	if p.synAck {
		return handshakeKey{
			remoteIP:   p.srcIP,
			remotePort: p.srcPort,
			localPort:  p.dstPort,
		}
	}
	return handshakeKey{
		remoteIP:   p.dstIP,
		remotePort: p.dstPort,
		localPort:  p.srcPort,
	}
}

func (p parsedTCPSYN) outboundIPLayer(ipTTL uint8) gopacket.NetworkLayer {
	if p.isIPv6 {
		return &layers.IPv6{
			Version:    6,
			FlowLabel:  p.flowLabel,
			NextHeader: layers.IPProtocolTCP,
			HopLimit:   ipTTL,
			SrcIP:      slices.Clone(p.srcIP.AsSlice()),
			DstIP:      slices.Clone(p.dstIP.AsSlice()),
		}
	}
	return &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      ipTTL,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    slices.Clone(p.srcIP.AsSlice()),
		DstIP:    slices.Clone(p.dstIP.AsSlice()),
	}
}

// buildClientConnInfo builds a client->server ConnectionInfo by inverting a captured SYN-ACK packet.
func (p parsedTCPSYN) buildClientConnInfo(clientWin uint16, clientFlowLabel uint32, ip4TTL, ip6HopLimit uint8, link gopacket.LinkLayer, sendLink func([]byte) error) *ConnectionInfo {
	var ipLayer gopacket.NetworkLayer
	if p.isIPv6 {
		ipLayer = &layers.IPv6{
			Version:    6,
			FlowLabel:  clientFlowLabel,
			NextHeader: layers.IPProtocolTCP,
			HopLimit:   ip6HopLimit,
			SrcIP:      slices.Clone(p.dstIP.AsSlice()),
			DstIP:      slices.Clone(p.srcIP.AsSlice()),
		}
	} else {
		ipLayer = &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      ip4TTL,
			Protocol: layers.IPProtocolTCP,
			SrcIP:    slices.Clone(p.dstIP.AsSlice()),
			DstIP:    slices.Clone(p.srcIP.AsSlice()),
		}
	}

	info := &ConnectionInfo{
		Link:     link,
		IP:       ipLayer,
		sendLink: sendLink,
		TCP: layers.TCP{
			SrcPort: layers.TCPPort(p.dstPort),
			DstPort: layers.TCPPort(p.srcPort),
			Seq:     p.ack - 1,
			Ack:     p.seq + 1,
			Window:  clientWin,
		},
	}

	if tsVal, tsEcr, ok := parseTCPTimestamp(p.tcpOpts); ok {
		info.TCP.Options = []layers.TCPOption{
			makeStaleTimestampOption(tsEcr, tsVal),
		}
	}

	return info
}

// invertEthernetHeader parses a 14-byte Ethernet header and returns a cloned client->server Ethernet layer.
func invertEthernetHeader(frame []byte) *layers.Ethernet {
	if len(frame) < 14 {
		return nil
	}
	return &layers.Ethernet{
		SrcMAC:       slices.Clone(frame[0:6]),
		DstMAC:       slices.Clone(frame[6:12]),
		EthernetType: layers.EthernetType(binary.BigEndian.Uint16(frame[12:14])),
	}
}

func parseTCPTimestamp(opts []byte) (tsVal, tsEcr uint32, ok bool) {
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == uint8(layers.TCPOptionKindTimestamps) && optLen == 10 {
			return binary.BigEndian.Uint32(opts[i+2 : i+6]), binary.BigEndian.Uint32(opts[i+6 : i+10]), true
		}
		i += optLen
	}
	return 0, 0, false
}

func parseTCPTFOCookie(opts []byte) ([]byte, bool) {
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == 34 && optLen > 2 {
			return bytes.Clone(opts[i+2 : i+optLen]), true
		}
		i += optLen
	}
	return nil, false
}
