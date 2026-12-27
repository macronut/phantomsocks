//go:build windows && windivert

package packet

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/macronut/godivert"
)

const (
	winDivertTFOCookieTTL      = 30 * time.Minute
	winDivertMaxTFOCookies     = 1024
	winDivertRandFlowIdleClose = 5 * time.Second
	winDivertMaxRecvErrors     = 8
)

type winDivertTFOCookie struct {
	cookie  []byte
	expires time.Time
}

var winDivertHintMap = selectHints(
	"none",
	"https", "h2", "h3",
	"ipv4", "ipv6", "fakeip",
	"move", "strip", "fronting", "tls1.3",
	"ttl", "tcp-ttl", "w-md5", "tcp-badopt", "ipv6-ah", "ipv6-destopt", "ipv6-padn", "n-ack", "w-ack", "w-csum", "w-seq", "w-time",
	"tfo", "udp", "quic", "no-tcp", "delay", "race",
	"reverse", "ofo", "df", "sat", "rand", "rand-flow", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "insecure", "tls-bad-fake", "keep-alive", "synx2", "udp-init-zero",
	"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
)

const winDivertAddrImpostorBit = 1 << 2

type winDivertFlowEntry struct {
	tracker *RandFlowTracker
}

type randFlowCloseConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *randFlowCloseConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}

func (c *randFlowCloseConn) Unwrap() net.Conn {
	return c.Conn
}

type winDivertFlowHandle struct {
	raw       *godivert.WinDivertHandle
	closeOnce sync.Once
	closeErr  error
}

func (h *winDivertFlowHandle) close() error {
	if h == nil {
		return nil
	}
	h.closeOnce.Do(func() {
		if h.raw != nil {
			h.closeErr = h.raw.Close()
		}
	})
	return h.closeErr
}

var (
	tfoCookiesMu          sync.RWMutex
	tfoCookies            = make(map[string]winDivertTFOCookie)
	winDivertStartMu      sync.Once
	winDivertLock         sync.Mutex
	winDivert             *godivert.WinDivertHandle
	winDivertRandFlowMu   sync.RWMutex
	winDivertRandFlows    map[handshakeKey]*winDivertFlowEntry
	winDivertRandFlowCnt  atomic.Int32
	winDivertRandFlowHdl  *winDivertFlowHandle
	winDivertRandFlowIdle *time.Timer
)

func loadWinDivertTFOCookie(dstIP string) ([]byte, bool) {
	now := time.Now()
	tfoCookiesMu.RLock()
	entry, ok := tfoCookies[dstIP]
	tfoCookiesMu.RUnlock()
	if !ok {
		return nil, false
	}
	if len(entry.cookie) == 0 || now.After(entry.expires) {
		tfoCookiesMu.Lock()
		if cur, ok := tfoCookies[dstIP]; ok && (len(cur.cookie) == 0 || now.After(cur.expires)) {
			delete(tfoCookies, dstIP)
		}
		tfoCookiesMu.Unlock()
		return nil, false
	}
	return entry.cookie, true
}

func storeWinDivertTFOCookie(dstIP string, cookie []byte) {
	if len(cookie) == 0 {
		return
	}
	now := time.Now()
	tfoCookiesMu.Lock()
	if _, exists := tfoCookies[dstIP]; !exists && len(tfoCookies) >= winDivertMaxTFOCookies {
		for k, v := range tfoCookies {
			if now.After(v.expires) {
				delete(tfoCookies, k)
			}
		}
		if len(tfoCookies) >= winDivertMaxTFOCookies {
			clear(tfoCookies)
		}
	}
	tfoCookies[dstIP] = winDivertTFOCookie{
		cookie:  bytes.Clone(cookie),
		expires: now.Add(winDivertTFOCookieTTL),
	}
	tfoCookiesMu.Unlock()
}

func deleteWinDivertTFOCookie(dstIP string) {
	tfoCookiesMu.Lock()
	delete(tfoCookies, dstIP)
	tfoCookiesMu.Unlock()
}

type winDivertBackend struct {
	baseBackend
}

var defaultBackend Backend = winDivertBackend{}

func (winDivertBackend) Name() string               { return "windivert" }
func (winDivertBackend) Hints() map[string]Hints    { return winDivertHintMap }
func (winDivertBackend) SupportsInjection() bool    { return true }
func (winDivertBackend) SupportsTFOInjection() bool { return true }

func (b winDivertBackend) StartMonitor(devices []string) bool {
	winDivertStartMu.Do(func() {
		go b.monitorWinDivert(0)
	})
	return true
}

func sendWinDivertRaw(raw []byte, count int) error {
	divertAddr := godivert.WinDivertAddress{Data: winDivertAddrImpostorBit}
	divertPacket := godivert.Packet{
		Raw:       raw,
		PacketLen: uint(len(raw)),
		Addr:      &divertAddr,
	}

	for range count {
		if _, err := winDivert.Send(&divertPacket); err != nil {
			return err
		}
	}
	return nil
}

func sendWinDivertTFORST(pkt parsedTCPSYN, clientFlowLabel uint32) {
	ipLayer := pkt.buildClientConnInfo(0, clientFlowLabel, 128, 64, nil, nil).IP
	tcpLayer := &layers.TCP{
		SrcPort:    layers.TCPPort(pkt.dstPort),
		DstPort:    layers.TCPPort(pkt.srcPort),
		Seq:        pkt.ack,
		DataOffset: 5,
		RST:        true,
	}
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}
	raw := serializePacketLayers(nil, ipLayer, tcpLayer, nil, 0, 0, opts)
	if err := sendWinDivertRaw(raw, 1); err != nil {
		slog.Debug("winDivert TFO RST send failed", "err", err)
	}
}

func (b winDivertBackend) sendTFOSYN(connInfo *ConnectionInfo, payload, cookie []byte, count int) error {
	tcpLayer := connInfo.TCP
	if len(cookie) == 0 {
		payload = nil
	}
	if len(payload) > 0 {
		tcpLayer.Seq -= uint32(len(payload))
	}
	tcpLayer.ECE = false
	tcpLayer.CWR = false

	tcpOpts := make([]layers.TCPOption, len(connInfo.TCP.Options), len(connInfo.TCP.Options)+1)
	copy(tcpOpts, connInfo.TCP.Options)
	tcpOpts = append(tcpOpts, layers.TCPOption{
		OptionType:   34,
		OptionLength: uint8(len(cookie) + 2),
		OptionData:   cookie,
	})
	tcpLayer.Options = tcpOpts

	payload, opts := applyTCPHints(&tcpLayer, payload, TCPHintTFO)
	raw := serializePacketLayers(nil, connInfo.IP, &tcpLayer, payload, TCPHintTFO, 0, opts)
	return sendWinDivertRaw(raw, count)
}

func (b winDivertBackend) monitorWinDivert(layer uint8) {
	const filter = "tcp.Syn"

	var err error
	winDivertLock.Lock()
	winDivert, err = godivert.WinDivertOpen(filter, layer, 1, 0)
	winDivertLock.Unlock()
	if err != nil {
		slog.Error("winDivert open failed", "err", err)
		return
	}
	defer winDivert.Close()

	handshakes.addMonitor()
	defer handshakes.removeMonitor()

	for {
		divertPacket, err := winDivert.Recv()
		if err != nil {
			slog.Error("winDivert recv failed", "err", err)
			continue
		}

		// Zero-allocation fast path: skip unrelated system SYN/SYN-ACK traffic immediately.
		pkt, ok := parseCapturedIPTCP(divertPacket.Raw)
		if !ok {
			winDivert.Send(divertPacket)
			continue
		}
		w := handshakes.lookup(pkt.handshakeKey())
		if w == nil {
			winDivert.Send(divertPacket)
			continue
		}

		if !pkt.synAck {
			hint, doSYNX2, tfoPayload, isTFO := w.recordSYN(pkt.seq, pkt.window, pkt.flowLabel)
			if isTFO {
				var gopkt gopacket.Packet
				if pkt.isIPv6 {
					gopkt = gopacket.NewPacket(divertPacket.Raw, layers.LayerTypeIPv6, gopacket.Default)
				} else {
					gopkt = gopacket.NewPacket(divertPacket.Raw, layers.LayerTypeIPv4, gopacket.Default)
				}
				ipLayer := gopkt.NetworkLayer()
				tcpLayer, ok := gopkt.TransportLayer().(*layers.TCP)
				if !ok || ipLayer == nil {
					winDivert.Send(divertPacket)
					continue
				}
				switch ip := ipLayer.(type) {
				case *layers.IPv4:
					ip.TOS = 0
				case *layers.IPv6:
					ip.TrafficClass = 0
				}

				cookie, hasCookie := loadWinDivertTFOCookie(pkt.dstIP.String())
				var sendPayload []byte
				if hasCookie && len(tfoPayload) > 0 {
					sendPayload = tfoPayload
				}
				w.recordTFOSent(uint32(len(sendPayload)))

				count := 1
				if hint&TCPHintSYNX2 != 0 {
					count = 2
				}
				connInfo := &ConnectionInfo{IP: ipLayer, TCP: *tcpLayer}
				if err := b.sendTFOSYN(connInfo, sendPayload, cookie, count); err != nil {
					slog.Debug("winDivert TFO SYN send failed", "err", err)
				}
				continue
			}

			winDivert.Send(divertPacket)
			if doSYNX2 {
				winDivert.Send(divertPacket)
			}
			continue
		}

		cookie, hasCookie := parseTCPTFOCookie(pkt.tcpOpts)
		hint, clientWin, clientFlowLabel, accepted, rejected, abort := w.evaluateSYNACK(pkt.ack, hasCookie)

		if hint&TCPHintTFO != 0 {
			if hasCookie {
				storeWinDivertTFOCookie(pkt.srcIP.String(), cookie)
			} else if rejected {
				deleteWinDivertTFOCookie(pkt.srcIP.String())
			}
		}

		if rejected {
			// Server rejected TFO payload (e.g. rotated/expired cookie).
			// Update cookie state and reset the peer before aborting ConnectEx so the retry sees the fresh cookie.
			sendWinDivertTFORST(pkt, clientFlowLabel)
			if abort != nil {
				abort()
			}
			continue
		}

		winDivert.Send(divertPacket)

		connInfo := pkt.buildClientConnInfo(clientWin, clientFlowLabel, 128, 64, nil, nil)
		connInfo.tfoInjected = accepted
		w.deliver(connInfo)
	}
}

func (b winDivertBackend) ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	if hint&TCPHintTFO != 0 {
		var dstIP string
		switch ip := connInfo.IP.(type) {
		case *layers.IPv4:
			dstIP = ip.DstIP.String()
		case *layers.IPv6:
			dstIP = ip.DstIP.String()
		}
		cookie, _ := loadWinDivertTFOCookie(dstIP)
		return b.sendTFOSYN(connInfo, payload, cookie, count)
	}

	if shouldSkipIPv6OnlyFake(connInfo.IP, hint) {
		return nil
	}

	tcpLayer := buildModifiedTCP(connInfo, hint, len(connInfo.TCP.Options) > 0)
	payload, options := applyTCPHints(tcpLayer, payload, hint)
	raw := serializePacketLayers(nil, connInfo.IP, tcpLayer, payload, hint, ttl, options)
	return sendWinDivertRaw(raw, count)
}

func (winDivertBackend) dialForcedTFO(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	if !handshakes.hasActiveMonitors() {
		return nil, nil, ErrFastOpenFailed
	}

	dstIP := raddr.IP.String()
	// Cold cache: prime once with a cookie-request SYN before attempting payload injection.
	if _, ok := loadWinDivertTFOCookie(dstIP); !ok {
		conn, _, waiter, err := dialTrackedHandshakeWithWaiter(context.Background(), laddr, raddr, cfg, nil, nil, nil)
		if err != nil {
			return nil, nil, err
		}
		conn.Close()
		if waiter == nil {
			return nil, nil, ErrFastOpenFailed
		}
		_, _, cookieReceived := waiter.tfoOutcome()
		if !cookieReceived {
			return nil, nil, ErrFastOpenFailed
		}
	}

	// Warm cache: inject payload into SYN; if the server rotated its cookie and rejected
	// the payload, evaluateSYNACK aborts ConnectEx immediately and we retry once with the fresh cookie.
	for attempt := range 2 {
		ctx, cancel := context.WithCancel(context.Background())
		conn, info, waiter, err := dialTrackedHandshakeWithWaiter(ctx, laddr, raddr, cfg, payload, nil, func(w *handshakeWaiter) {
			w.setAbort(cancel)
		})
		cancel()

		if err == nil && info != nil && info.TFOInjected() {
			return conn, info, nil
		}
		if conn != nil {
			conn.Close()
		}

		if waiter != nil {
			_, rejected, cookieReceived := waiter.tfoOutcome()
			if rejected {
				if attempt == 0 && cookieReceived {
					continue
				}
				return nil, nil, ErrFastOpenFailed
			}
		}
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, ErrFastOpenFailed
	}

	return nil, nil, ErrFastOpenFailed
}

func registerWinDivertRandFlow(key handshakeKey, entry *winDivertFlowEntry) {
	winDivertRandFlowMu.Lock()
	if winDivertRandFlows == nil {
		winDivertRandFlows = make(map[handshakeKey]*winDivertFlowEntry)
	}
	if _, replaced := winDivertRandFlows[key]; !replaced {
		winDivertRandFlowCnt.Add(1)
	}
	winDivertRandFlows[key] = entry
	if winDivertRandFlowIdle != nil {
		winDivertRandFlowIdle.Stop()
		winDivertRandFlowIdle = nil
	}
	if winDivertRandFlowHdl == nil {
		const filter = "outbound and ipv6 and tcp and tcp.PayloadLength > 0 and !impostor"
		raw, err := godivert.WinDivertOpen(filter, 0, 2, 0)
		if err != nil {
			slog.Error("winDivert rand-flow open failed", "err", err)
		} else {
			handle := &winDivertFlowHandle{raw: raw}
			winDivertRandFlowHdl = handle
			go monitorWinDivertRandFlow(handle)
		}
	}
	winDivertRandFlowMu.Unlock()
}

func unregisterWinDivertRandFlow(key handshakeKey, entry *winDivertFlowEntry) {
	winDivertRandFlowMu.Lock()
	if cur, ok := winDivertRandFlows[key]; ok && cur == entry {
		delete(winDivertRandFlows, key)
		if winDivertRandFlowCnt.Add(-1) == 0 && winDivertRandFlowHdl != nil {
			if winDivertRandFlowIdle != nil {
				winDivertRandFlowIdle.Stop()
			}
			var timer *time.Timer
			timer = time.AfterFunc(winDivertRandFlowIdleClose, func() {
				winDivertRandFlowMu.Lock()
				if winDivertRandFlowIdle != timer {
					winDivertRandFlowMu.Unlock()
					return
				}
				winDivertRandFlowIdle = nil
				var h *winDivertFlowHandle
				if winDivertRandFlowCnt.Load() == 0 {
					h = winDivertRandFlowHdl
					winDivertRandFlowHdl = nil
				}
				winDivertRandFlowMu.Unlock()
				if h != nil {
					_ = h.close()
				}
			})
			winDivertRandFlowIdle = timer
		}
	}
	winDivertRandFlowMu.Unlock()
}

func lookupWinDivertRandFlow(key handshakeKey) *winDivertFlowEntry {
	if winDivertRandFlowCnt.Load() == 0 {
		return nil
	}
	winDivertRandFlowMu.RLock()
	entry := winDivertRandFlows[key]
	winDivertRandFlowMu.RUnlock()
	return entry
}

func maybeRandomizeWinDivertFlowLabel(raw []byte) {
	if len(raw) < 60 || raw[0]>>4 != 6 || raw[6] != 6 {
		return
	}
	dataOff := int(raw[52]>>4) * 4
	if dataOff < 20 || 40+dataOff >= len(raw) || raw[53]&0x02 != 0 {
		return
	}
	key := handshakeKey{
		remoteIP:   netip.AddrFrom16([16]byte(raw[24:40])),
		remotePort: binary.BigEndian.Uint16(raw[42:44]),
		localPort:  binary.BigEndian.Uint16(raw[40:42]),
	}
	entry := lookupWinDivertRandFlow(key)
	if entry == nil {
		return
	}
	seq := binary.BigEndian.Uint32(raw[44:48])
	if entry.tracker.Contains(seq) {
		SetIPv6FlowLabel(raw, entry.tracker.NextFlowLabel())
	}
}

func monitorWinDivertRandFlow(handle *winDivertFlowHandle) {
	defer func() {
		winDivertRandFlowMu.Lock()
		if winDivertRandFlowHdl == handle {
			winDivertRandFlowHdl = nil
		}
		winDivertRandFlowMu.Unlock()
		_ = handle.close()
	}()

	consecutiveErrs := 0
	for {
		pkt, err := handle.raw.Recv()
		if err != nil {
			winDivertRandFlowMu.RLock()
			closed := winDivertRandFlowHdl != handle
			winDivertRandFlowMu.RUnlock()
			if closed {
				return
			}
			consecutiveErrs++
			slog.Error("winDivert rand-flow recv failed", "err", err, "consecutive", consecutiveErrs)
			if consecutiveErrs >= winDivertMaxRecvErrors {
				return
			}
			time.Sleep(time.Duration(consecutiveErrs) * 20 * time.Millisecond)
			continue
		}
		consecutiveErrs = 0
		if !pkt.Addr.Impostor() && winDivertRandFlowCnt.Load() > 0 {
			maybeRandomizeWinDivertFlowLabel(pkt.Raw)
		}
		handle.raw.Send(pkt)
	}
}

func attachWinDivertRandFlow(conn net.Conn, info *ConnectionInfo, raddr *net.TCPAddr, cfg DialConfig) net.Conn {
	if conn == nil || info == nil || raddr == nil || raddr.IP == nil || raddr.IP.To4() != nil || cfg.TCPHint&TCPHintRandFlow == 0 {
		return conn
	}
	key, ok := makeHandshakeKey(raddr.IP, uint16(raddr.Port), uint16(info.TCP.SrcPort))
	if !ok {
		return conn
	}
	entry := &winDivertFlowEntry{tracker: &RandFlowTracker{}}
	registerWinDivertRandFlow(key, entry)
	info.onRandFlow = entry.tracker.Add
	return &randFlowCloseConn{
		Conn: conn,
		onClose: func() {
			unregisterWinDivertRandFlow(key, entry)
		},
	}
}

func (b winDivertBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	var (
		conn net.Conn
		info *ConnectionInfo
		err  error
	)
	if cfg.TCPHint&TCPHintTFO != 0 && len(payload) > 0 {
		conn, info, err = b.dialForcedTFO(laddr, raddr, cfg, payload)
	} else {
		conn, info, err = dialTrackedHandshake(laddr, raddr, cfg, nil, nil)
	}
	if err != nil {
		return nil, nil, err
	}
	return attachWinDivertRandFlow(conn, info, raddr, cfg), info, nil
}
