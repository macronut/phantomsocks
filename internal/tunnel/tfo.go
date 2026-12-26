//go:build tunnel

package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/macronut/phantomsocks/internal/packet"
)

const (
	tfoCookieTTL        = 30 * time.Minute
	tfoMaxCachedCookies = 1024
	tcpOptMSS           = 2
	tcpOptFastOpen      = 34
	tcpMaxOptionSize    = 40
	defaultPeerMSS      = 536 // RFC 1122 default when MSS option is absent
)

// tfoHandshakeTimeout caps each forced-TFO handshake attempt so a TFO blackhole
// middlebox fails over cleanly even when outbound.Timeout uses the 65535 ms default.
var tfoHandshakeTimeout = 5 * time.Second

type tfoCookieEntry struct {
	cookie  []byte
	peerMSS uint16
	expires time.Time
}

type tfoHandshakeKey struct {
	remoteIP   netip.Addr
	remotePort uint16
	localPort  uint16
}

type tfoHandshake struct {
	mu         sync.Mutex
	cookie     []byte
	payload    []byte
	synx2      bool
	origSeq    uint32
	hasOrigSeq bool
	sentLen    int
	cookieRcv  bool
	accepted   bool
	rejected   bool
	abortOnce  sync.Once
	aborted    chan struct{}
	abortFn    func()
}

func newTFOHandshake(cookie, payload []byte, synx2 bool) *tfoHandshake {
	return &tfoHandshake{
		cookie:  cookie,
		payload: payload,
		synx2:   synx2,
		aborted: make(chan struct{}),
	}
}

func (h *tfoHandshake) setAbort(fn func()) {
	h.mu.Lock()
	h.abortFn = fn
	rejected := h.rejected
	h.mu.Unlock()
	if rejected {
		h.triggerAbort()
	}
}

func (h *tfoHandshake) triggerAbort() {
	h.abortOnce.Do(func() {
		close(h.aborted)
		h.mu.Lock()
		fn := h.abortFn
		h.mu.Unlock()
		if fn != nil {
			fn()
		}
	})
}

func (h *tfoHandshake) recordOutboundSYN(seq uint32) (origSeq uint32, cookie, payload []byte, count int) {
	h.mu.Lock()
	defer h.mu.Unlock()

	first := !h.hasOrigSeq
	if first {
		h.origSeq = seq
		h.hasOrigSeq = true
	}
	origSeq = h.origSeq
	cookie = h.cookie
	payload = h.payload
	count = 1
	if first && h.synx2 {
		count = 2
	}
	return origSeq, cookie, payload, count
}

func (h *tfoHandshake) markSentLen(n int) {
	h.mu.Lock()
	h.sentLen = n
	h.mu.Unlock()
}

func (h *tfoHandshake) evaluateSYNACK(ack uint32, cookieReceived bool) (sentLen int, accepted, rejected bool) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if cookieReceived {
		h.cookieRcv = true
	}
	sentLen = h.sentLen
	if h.sentLen > 0 && h.hasOrigSeq {
		if ack == h.origSeq+1 {
			h.accepted = true
			accepted = true
		} else {
			h.accepted = false
			h.rejected = true
			rejected = true
		}
	}
	return sentLen, accepted, rejected
}

func (h *tfoHandshake) outcome() (accepted, rejected, cookieReceived bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.accepted, h.rejected, h.cookieRcv
}

func (h *tfoHandshake) rstAckInfo() (origSeq uint32, sentLen int, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.origSeq, h.sentLen, h.hasOrigSeq && h.sentLen > 0
}

type tfoState struct {
	mu         sync.Mutex
	cookies    map[netip.Addr]tfoCookieEntry
	handshakes map[tfoHandshakeKey]*tfoHandshake
	active     atomic.Int32
}

func (s *tfoState) loadCookie(remote netip.Addr) (tfoCookieEntry, bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.cookies[remote]
	if !ok {
		return tfoCookieEntry{}, false
	}
	if len(entry.cookie) == 0 || now.After(entry.expires) {
		delete(s.cookies, remote)
		return tfoCookieEntry{}, false
	}
	entry.cookie = bytes.Clone(entry.cookie)
	return entry, true
}

func (s *tfoState) storeCookie(remote netip.Addr, cookie []byte, peerMSS uint16) {
	if len(cookie) < 4 || len(cookie) > 16 {
		return
	}
	if peerMSS == 0 {
		peerMSS = defaultPeerMSS
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cookies == nil {
		s.cookies = make(map[netip.Addr]tfoCookieEntry)
	}
	if _, exists := s.cookies[remote]; !exists && len(s.cookies) >= tfoMaxCachedCookies {
		for k := range s.cookies {
			delete(s.cookies, k)
			break
		}
	}
	s.cookies[remote] = tfoCookieEntry{
		cookie:  bytes.Clone(cookie),
		peerMSS: peerMSS,
		expires: time.Now().Add(tfoCookieTTL),
	}
}

func (s *tfoState) deleteCookie(remote netip.Addr) {
	s.mu.Lock()
	delete(s.cookies, remote)
	s.mu.Unlock()
}

func (s *tfoState) register(key tfoHandshakeKey, h *tfoHandshake) {
	s.mu.Lock()
	if s.handshakes == nil {
		s.handshakes = make(map[tfoHandshakeKey]*tfoHandshake)
	}
	if _, replaced := s.handshakes[key]; !replaced {
		s.active.Add(1)
	}
	s.handshakes[key] = h
	s.mu.Unlock()
}

func (s *tfoState) unregister(key tfoHandshakeKey, h *tfoHandshake) {
	s.mu.Lock()
	if cur, ok := s.handshakes[key]; ok && cur == h {
		delete(s.handshakes, key)
		s.active.Add(-1)
	}
	s.mu.Unlock()
}

func (s *tfoState) lookup(key tfoHandshakeKey) *tfoHandshake {
	if s.active.Load() == 0 {
		return nil
	}
	s.mu.Lock()
	h := s.handshakes[key]
	s.mu.Unlock()
	return h
}

func parseTCPSynOptions(opts []byte) (cookie []byte, hasCookie bool, peerMSS uint16, tsVal, tsEcr uint32, hasTS bool) {
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 { // EOL
			break
		}
		if kind == tcpOptNOP {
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
		switch kind {
		case tcpOptMSS:
			if optLen == 4 {
				peerMSS = binary.BigEndian.Uint16(opts[i+2 : i+4])
			}
		case tcpOptTimestamp:
			if optLen == tcpOptTimestampLen {
				tsVal = binary.BigEndian.Uint32(opts[i+2 : i+6])
				tsEcr = binary.BigEndian.Uint32(opts[i+6 : i+10])
				hasTS = true
			}
		case tcpOptFastOpen:
			if optLen >= 6 && optLen <= 18 {
				cookie = bytes.Clone(opts[i+2 : i+optLen])
				hasCookie = true
			}
		}
		i += optLen
	}
	return cookie, hasCookie, peerMSS, tsVal, tsEcr, hasTS
}

func setIPv6TCPChecksum(pkt []byte) {
	ip := header.IPv6(pkt)
	seg := header.TCP(pkt[header.IPv6MinimumSize:])
	seg.SetChecksum(0)
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(seg)))
	seg.SetChecksum(^checksum.Checksum(seg, pseudo))
}

func rewriteIPv6TFOSYN(orig []byte, origSeq uint32, cookie, payload []byte) ([]byte, bool) {
	if len(orig) < header.IPv6MinimumSize+header.TCPMinimumSize || orig[0]>>4 != 6 || orig[6] != uint8(header.TCPProtocolNumber) {
		return nil, false
	}
	origTCP := header.TCP(orig[header.IPv6MinimumSize:])
	origDataOff := int(origTCP.DataOffset())
	if origDataOff < header.TCPMinimumSize || origDataOff > len(origTCP) {
		return nil, false
	}
	if len(cookie) == 0 {
		payload = nil
	}
	if len(cookie) > 16 {
		return nil, false
	}

	origOpts := origTCP[header.TCPMinimumSize:origDataOff]
	optLen := len(origOpts) + 2 + len(cookie)
	paddedOptLen := (optLen + 3) &^ 3
	if paddedOptLen > tcpMaxOptionSize {
		return nil, false
	}

	newTCPHdrLen := header.TCPMinimumSize + paddedOptLen
	totalLen := header.IPv6MinimumSize + newTCPHdrLen + len(payload)
	pkt := make([]byte, totalLen)
	copy(pkt[:header.IPv6MinimumSize], orig[:header.IPv6MinimumSize])

	ip := header.IPv6(pkt)
	ip.SetPayloadLength(uint16(newTCPHdrLen + len(payload)))

	seg := header.TCP(pkt[header.IPv6MinimumSize:])
	copy(seg[:header.TCPMinimumSize], origTCP[:header.TCPMinimumSize])
	copy(seg[header.TCPMinimumSize:header.TCPMinimumSize+len(origOpts)], origOpts)

	off := header.TCPMinimumSize + len(origOpts)
	seg[off] = tcpOptFastOpen
	seg[off+1] = byte(2 + len(cookie))
	copy(seg[off+2:], cookie)
	for i := off + 2 + len(cookie); i < newTCPHdrLen; i++ {
		seg[i] = tcpOptNOP
	}

	seg[header.TCPDataOffset] = byte(newTCPHdrLen/4) << 4
	seg.SetFlags(uint8(origTCP.Flags() &^ (header.TCPFlagEce | header.TCPFlagCwr)))
	if len(payload) > 0 {
		// Shift SYN sequence back by len(payload) so the peer's TFO SYN-ACK
		// acknowledges (origSeq - len(payload)) + 1 + len(payload) == origSeq + 1,
		// matching unmodified gVisor's expected sequence space.
		seg.SetSequenceNumber(origSeq - uint32(len(payload)))
		copy(seg[newTCPHdrLen:], payload)
	} else {
		seg.SetSequenceNumber(origSeq)
	}

	setIPv6TCPChecksum(pkt)
	return pkt, true
}

func splitIPv6SYNACK(orig []byte, tsVal, tsEcr uint32, hasTS bool) ([]byte, []byte, bool) {
	if len(orig) < header.IPv6MinimumSize+header.TCPMinimumSize || orig[0]>>4 != 6 || orig[6] != uint8(header.TCPProtocolNumber) {
		return nil, nil, false
	}
	origTCP := header.TCP(orig[header.IPv6MinimumSize:])
	origDataOff := int(origTCP.DataOffset())
	if origDataOff < header.TCPMinimumSize || origDataOff > len(origTCP) {
		return nil, nil, false
	}
	tcpPayload := origTCP[origDataOff:]
	flags := origTCP.Flags()
	if len(tcpPayload) == 0 && !flags.Contains(header.TCPFlagFin) {
		return nil, nil, false
	}

	// 1. Pure SYN-ACK without payload or FIN so gVisor transitions to ESTABLISHED.
	synAckLen := header.IPv6MinimumSize + origDataOff
	p1 := make([]byte, synAckLen)
	copy(p1, orig[:synAckLen])
	ip1 := header.IPv6(p1)
	ip1.SetPayloadLength(uint16(origDataOff))
	tcp1 := header.TCP(p1[header.IPv6MinimumSize:])
	tcp1.SetFlags(uint8(flags &^ (header.TCPFlagFin | header.TCPFlagPsh)))
	setIPv6TCPChecksum(p1)

	// 2. Follow-up ACK carrying any piggybacked data and/or FIN starting at seq+1.
	var opts2 []byte
	if hasTS {
		opts2 = encodeTimestampOption(tsVal, tsEcr)
	}
	tcpHdrLen2 := header.TCPMinimumSize + len(opts2)
	p2 := make([]byte, header.IPv6MinimumSize+tcpHdrLen2+len(tcpPayload))
	copy(p2[:header.IPv6MinimumSize], orig[:header.IPv6MinimumSize])
	ip2 := header.IPv6(p2)
	ip2.SetPayloadLength(uint16(tcpHdrLen2 + len(tcpPayload)))
	tcp2 := header.TCP(p2[header.IPv6MinimumSize:])
	copy(tcp2[:header.TCPMinimumSize], origTCP[:header.TCPMinimumSize])
	tcp2.SetSequenceNumber(origTCP.SequenceNumber() + 1)
	tcp2[header.TCPDataOffset] = byte(tcpHdrLen2/4) << 4
	tcp2.SetFlags(uint8(flags &^ header.TCPFlagSyn))
	if len(opts2) > 0 {
		copy(tcp2[header.TCPMinimumSize:tcpHdrLen2], opts2)
	}
	copy(tcp2[tcpHdrLen2:], tcpPayload)
	setIPv6TCPChecksum(p2)

	return p1, p2, true
}

func buildIPv6TFORST(synAck []byte, seq uint32) []byte {
	if len(synAck) < header.IPv6MinimumSize+header.TCPMinimumSize {
		return nil
	}
	inTCP := header.TCP(synAck[header.IPv6MinimumSize:])
	pkt := make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize)
	pkt[0] = 0x60

	ip := header.IPv6(pkt)
	ip.SetPayloadLength(header.TCPMinimumSize)
	ip.SetNextHeader(uint8(header.TCPProtocolNumber))
	ip.SetHopLimit(64)
	copy(pkt[8:24], synAck[24:40])
	copy(pkt[24:40], synAck[8:24])

	seg := header.TCP(pkt[header.IPv6MinimumSize:])
	seg.SetSourcePort(inTCP.DestinationPort())
	seg.SetDestinationPort(inTCP.SourcePort())
	seg.SetSequenceNumber(seq)
	seg.SetAckNumber(0)
	seg[header.TCPDataOffset] = byte(header.TCPMinimumSize/4) << 4
	seg.SetFlags(uint8(header.TCPFlagRst))
	seg.SetWindowSize(0)
	seg.SetUrgentPointer(0)
	setIPv6TCPChecksum(pkt)
	return pkt
}

func rewriteIPv6TFORSTAck(orig []byte, origSeq uint32, sentLen int) ([]byte, bool) {
	if len(orig) < header.IPv6MinimumSize+header.TCPMinimumSize || orig[0]>>4 != 6 || orig[6] != uint8(header.TCPProtocolNumber) {
		return nil, false
	}
	inTCP := header.TCP(orig[header.IPv6MinimumSize:])
	if !inTCP.Flags().Contains(header.TCPFlagRst | header.TCPFlagAck) {
		return nil, false
	}
	ack := inTCP.AckNumber()
	if ack == origSeq+1 {
		return nil, false
	}
	baseAck := origSeq - uint32(sentLen) + 1
	if uint32(ack-baseAck) > uint32(sentLen) {
		return nil, false
	}
	cp := bytes.Clone(orig)
	header.TCP(cp[header.IPv6MinimumSize:]).SetAckNumber(origSeq + 1)
	setIPv6TCPChecksum(cp)
	return cp, true
}

func (t *Stack) processOutboundTFO(raw []byte) ([][]byte, bool) {
	if t.tfo.active.Load() == 0 {
		return nil, false
	}
	if len(raw) < header.IPv6MinimumSize+header.TCPMinimumSize || raw[0]>>4 != 6 || raw[6] != uint8(header.TCPProtocolNumber) {
		return nil, false
	}
	seg := header.TCP(raw[header.IPv6MinimumSize:])
	flags := seg.Flags()
	if flags&(header.TCPFlagSyn|header.TCPFlagAck|header.TCPFlagRst) != header.TCPFlagSyn {
		return nil, false
	}
	key := tfoHandshakeKey{
		remoteIP:   netip.AddrFrom16([16]byte(raw[24:40])),
		remotePort: seg.DestinationPort(),
		localPort:  seg.SourcePort(),
	}
	h := t.tfo.lookup(key)
	if h == nil {
		return nil, false
	}

	origSeq, cookie, payload, count := h.recordOutboundSYN(seg.SequenceNumber())
	rewritten, ok := rewriteIPv6TFOSYN(raw, origSeq, cookie, payload)
	if !ok {
		// Never leak an unrewritten plain SYN for a tracked TFO handshake.
		return nil, true
	}
	if len(cookie) > 0 && len(payload) > 0 {
		h.markSentLen(len(payload))
	} else {
		h.markSentLen(0)
	}
	if count == 2 {
		return [][]byte{rewritten, rewritten}, true
	}
	return [][]byte{rewritten}, true
}

func (t *Stack) processInboundTFO(raw []byte) ([][]byte, bool) {
	if t.tfo.active.Load() == 0 {
		return nil, false
	}
	if len(raw) < header.IPv6MinimumSize+header.TCPMinimumSize || raw[0]>>4 != 6 || raw[6] != uint8(header.TCPProtocolNumber) {
		return nil, false
	}
	seg := header.TCP(raw[header.IPv6MinimumSize:])
	flags := seg.Flags()
	isRst := flags.Contains(header.TCPFlagRst)
	isSynAck := flags&(header.TCPFlagSyn|header.TCPFlagAck) == header.TCPFlagSyn|header.TCPFlagAck
	if !isRst && !isSynAck {
		return nil, false
	}
	dataOff := int(seg.DataOffset())
	if dataOff < header.TCPMinimumSize || dataOff > len(seg) {
		return nil, false
	}

	remoteIP := netip.AddrFrom16([16]byte(raw[8:24]))
	key := tfoHandshakeKey{
		remoteIP:   remoteIP,
		remotePort: seg.SourcePort(),
		localPort:  seg.DestinationPort(),
	}
	h := t.tfo.lookup(key)
	if h == nil {
		return nil, false
	}

	if isRst {
		if origSeq, sentLen, ok := h.rstAckInfo(); ok {
			if rewritten, changed := rewriteIPv6TFORSTAck(raw, origSeq, sentLen); changed {
				return [][]byte{rewritten}, true
			}
		}
		return nil, false
	}

	cookie, hasCookie, peerMSS, tsVal, tsEcr, hasTS := parseTCPSynOptions(seg[header.TCPMinimumSize:dataOff])
	sentLen, accepted, rejected := h.evaluateSYNACK(seg.AckNumber(), hasCookie)

	if hasCookie {
		t.tfo.storeCookie(remoteIP, cookie, peerMSS)
	} else if rejected {
		t.tfo.deleteCookie(remoteIP)
	}

	if rejected {
		if rst := buildIPv6TFORST(raw, seg.AckNumber()); rst != nil {
			go func() { _ = t.WriteIPv6Packets(rst) }()
		}
		h.triggerAbort()
		return nil, true
	}

	if sentLen > 0 && accepted {
		if p1, p2, split := splitIPv6SYNACK(raw, tsVal, tsEcr, hasTS); split {
			return [][]byte{p1, p2}, true
		}
	}
	return nil, false
}

// DialTCPFastOpen opens a userspace IPv6 TCP connection through the tunnel using forced TFO.
// When the cookie cache is cold, it primes a cookie-request SYN without leaking payload data,
// then reconnects with payload carried in SYN. It returns packet.ErrFastOpenFailed rather than
// falling back to a normal post-handshake write if the peer rejects TFO or does not support it.
func (t *Stack) DialTCPFastOpen(ctx context.Context, addr netip.AddrPort, cfg packet.DialConfig, payload []byte) (net.Conn, int, packet.PacketSender, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, nil, err
	}
	if len(payload) == 0 {
		return nil, 0, nil, packet.ErrFastOpenFailed
	}
	ip := addr.Addr()
	if !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
		return nil, 0, nil, fmt.Errorf("tunnel requires an IPv6 destination, got %s", ip)
	}
	if t.sixToFour != nil {
		if _, err := t.sixToFour.Destination(ip); err != nil {
			return nil, 0, nil, err
		}
	}

	entry, ok := t.tfo.loadCookie(ip)
	if !ok {
		if err := t.primeTFOCookie(ctx, addr); err != nil {
			return nil, 0, nil, err
		}
		entry, ok = t.tfo.loadCookie(ip)
		if !ok {
			return nil, 0, nil, packet.ErrFastOpenFailed
		}
	}

	captureHandshake := cfg.TCPHint&(packet.TCPHintInject|packet.TCPHintRandFlow) != 0
	for attempt := range 2 {
		maxSynPayload := t.maxTFOSynPayload(entry.peerMSS)
		if maxSynPayload <= 0 {
			return nil, 0, nil, packet.ErrFastOpenFailed
		}
		synPayload := payload[:min(len(payload), maxSynPayload)]

		conn, sender, h, err := t.dialTFOAttempt(ctx, addr, cfg, entry.cookie, synPayload, captureHandshake)
		accepted, rejected, cookieRcv := false, false, false
		if h != nil {
			accepted, rejected, cookieRcv = h.outcome()
		}
		if err == nil && conn != nil && accepted {
			return conn, len(synPayload), sender, nil
		}
		if conn != nil {
			conn.Close()
		}
		if rejected {
			if attempt == 0 && cookieRcv {
				entry, ok = t.tfo.loadCookie(ip)
				if ok {
					continue
				}
			}
			return nil, 0, nil, packet.ErrFastOpenFailed
		}
		if err != nil {
			return nil, 0, nil, err
		}
		return nil, 0, nil, packet.ErrFastOpenFailed
	}

	return nil, 0, nil, packet.ErrFastOpenFailed
}

func (t *Stack) maxTFOSynPayload(peerMSS uint16) int {
	mtu := t.mtu
	if mtu <= 0 {
		mtu = defaultMTU
	}
	localMSS := mtu - header.IPv6MinimumSize - header.TCPMinimumSize
	remoteMSS := int(peerMSS)
	if remoteMSS <= 0 {
		remoteMSS = defaultPeerMSS
	}
	return min(localMSS, remoteMSS) - tcpMaxOptionSize
}

func (t *Stack) primeTFOCookie(ctx context.Context, addr netip.AddrPort) error {
	conn, _, h, err := t.dialTFOAttempt(ctx, addr, packet.DialConfig{}, nil, nil, false)
	if conn != nil {
		conn.Close()
	}
	if err != nil {
		return err
	}
	if h == nil {
		return packet.ErrFastOpenFailed
	}
	_, _, cookieRcv := h.outcome()
	if !cookieRcv {
		return packet.ErrFastOpenFailed
	}
	return nil
}

func (t *Stack) dialTFOAttempt(
	ctx context.Context,
	addr netip.AddrPort,
	cfg packet.DialConfig,
	cookie, payload []byte,
	captureHandshake bool,
) (net.Conn, packet.PacketSender, *tfoHandshake, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}

	var queue waiter.Queue
	ep, err := t.stack.NewEndpoint(tcp.ProtocolNumber, ipv6.ProtocolNumber, &queue)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create TCP endpoint: %s", err)
	}

	if cfg.TCPHint&packet.TCPHintKeepAlive != 0 {
		ep.SocketOptions().SetKeepAlive(true)
	}
	if cfg.TCPHint&(packet.TCPHintFrag|packet.TCPHintInject|packet.TCPHintReverse|packet.TCPHintRandFlow) != 0 {
		ep.SocketOptions().SetDelayOption(false)
	}

	// Bind first so we know the exact ephemeral local port before SYN leaves the stack.
	if bindErr := ep.Bind(tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(t.ipv6.AsSlice()),
		Port: 0,
	}); bindErr != nil {
		ep.Close()
		return nil, nil, nil, fmt.Errorf("bind TCP endpoint: %s", bindErr)
	}
	localAddr, addrErr := ep.GetLocalAddress()
	if addrErr != nil || localAddr.Port == 0 {
		ep.Close()
		return nil, nil, nil, fmt.Errorf("resolve local TCP port: %v", addrErr)
	}

	var capture *tcpHandshakeCapture
	if captureHandshake {
		capture = &tcpHandshakeCapture{
			stack:    t,
			endpoint: ep,
			synx2:    false, // Handled by processOutboundTFO on the rewritten TFO SYN.
			randFlow: cfg.TCPHint&packet.TCPHintRandFlow != 0,
		}
		ep.SetOwner(capture)
	}

	h := newTFOHandshake(cookie, payload, len(cookie) > 0 && cfg.TCPHint&packet.TCPHintSYNX2 != 0)
	h.setAbort(ep.Close)
	key := tfoHandshakeKey{
		remoteIP:   addr.Addr(),
		remotePort: addr.Port(),
		localPort:  localAddr.Port,
	}
	t.tfo.register(key, h)
	defer t.tfo.unregister(key, h)

	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventErr | waiter.EventHUp)
	queue.EventRegister(&entry)
	defer queue.EventUnregister(&entry)

	attemptCtx, cancel := context.WithTimeout(ctx, tfoHandshakeTimeout)
	defer cancel()

	connectErr := ep.Connect(tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(addr.Addr().AsSlice()),
		Port: addr.Port(),
	})
	if _, connecting := connectErr.(*tcpip.ErrConnectStarted); connecting {
		select {
		case <-attemptCtx.Done():
			ep.Close()
			if ctx.Err() != nil {
				return nil, nil, h, ctx.Err()
			}
			if len(payload) > 0 {
				return nil, nil, h, packet.ErrFastOpenFailed
			}
			return nil, nil, h, attemptCtx.Err()
		case <-h.aborted:
			ep.Close()
			return nil, nil, h, packet.ErrFastOpenFailed
		case <-ready:
			connectErr = ep.LastError()
		}
	}
	if connectErr != nil {
		ep.Close()
		return nil, nil, h, fmt.Errorf("connect TCP to %s: %s", addr, connectErr)
	}

	var sender packet.PacketSender
	if captureHandshake && capture != nil {
		sender = newTunnelPacketSender(t, capture, capture.result.Load(), cfg.MaxTTL)
	}
	return gonet.NewTCPConn(&queue, ep), sender, h, nil
}
