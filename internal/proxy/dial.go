package proxy

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/resolver"
	"github.com/macronut/phantomsocks/internal/tlsutil"
)

var (
	sendWithOption       = packet.SendWithOption
	setIPv6AutoFlowLabel = packet.SetIPv6AutoFlowLabel
)

// safeMSS returns the segment payload cap for manual splitting/injection
// when Outbound.MTU is unset (0), without modifying socket TCP_MAXSEG.
func safeMSS(mtu uint16) int {
	if mtu > 0 {
		return int(mtu)
	}
	return 1220
}

func init() {
	resolver.TCPDialer = func(outbound *config.Outbound, host string, port int, payload []byte, offset, length int) (net.Conn, error) {
		conn, _, err := DialTCP(outbound, host, port, payload, offset, length)
		return conn, err
	}
	resolver.UDPDialer = DialUDP
	config.OuterUDPDialer = DialUDPWithDeadline
}

func shouldUseInjection(backend packet.Backend, tcpHint uint32) bool {
	if !backend.SupportsInjection() {
		return false
	}
	useTFO := tcpHint&config.TCPHintTFO != 0
	if useTFO {
		return backend.SupportsTFOInjection()
	}
	return tcpHint&(config.TCPHintInject|config.TCPHintRandFlow) != 0
}

func markRandFlow(sender packet.PacketSender, tcpHint uint32, seqLen int) {
	if sender == nil || tcpHint&config.TCPHintRandFlow == 0 || seqLen <= 0 {
		return
	}
	if r, ok := sender.(packet.FlowLabelRandomizer); ok {
		r.AddRandFlowRange(sender.Seq(), uint32(seqLen))
	}
}

func randFlowSeqLen(n, offset, cut int, tcpHint uint32) int {
	cut = min(cut, n)
	useDF := tcpHint&config.TCPHintDF != 0 && tcpHint&(config.TCPHintReverse|config.TCPHintOFO|config.TCPHintOOB|config.TCPHintFrag) == 0
	if useDF || tcpHint&config.TCPHintOOB == 0 {
		return n
	}
	segOffset := 0
	if tcpHint&config.TCPHintFrag != 0 && cut > 4 && (tcpHint&config.TCPHintOFO == 0 || offset > 4) {
		segOffset = 4
	}
	if cut > segOffset {
		return n + 1
	}
	return n
}

// DialTCP dials host:port through outbound using HTTP/2 or HTTP/3 CONNECT, a 6in4/6to4/connect-ip tunnel (directly or via @outbound device), userspace sockets, or raw packet injection.
func DialTCP(outbound *config.Outbound, host string, port int, header []byte, offset, length int) (net.Conn, packet.PacketSender, error) {
	if outbound.IsHTTP3Proxy() {
		return dialHTTP3ProxyTCP(outbound, host, port, header)
	}
	if outbound.IsHTTP2Proxy() {
		return dialHTTP2ProxyTCP(outbound, host, port, header)
	}
	if outbound.UsesProxyDevice() {
		return dialViaProxyDevice(outbound, host, port, header)
	}

	raddrs, err := resolver.GetRemoteAddresses(outbound, host, port)
	if err != nil {
		return nil, nil, err
	}

	if outbound.UsesTunnel() {
		return dialTunnel(outbound, raddrs, host, port, header, offset, length)
	}

	backend := packet.Current()
	if shouldUseInjection(backend, outbound.Hints.TCP) {
		return dialWithInjection(outbound, backend, raddrs, host, port, header, offset, length)
	}

	return dialUserspace(outbound, raddrs, host, port, header, offset, length)
}

func parseProxyHostPort(outbound *config.Outbound) (string, int, error) {
	if outbound.Protocol == config.ProtocolHTTP {
		defaultScheme := "http"
		if outbound.IsHTTPSProxy() {
			defaultScheme = "https"
		}
		proxyHost, proxyPort, _, _, err := parseHTTPProxyAddressWithScheme(outbound.Address, defaultScheme)
		return proxyHost, proxyPort, err
	}
	proxyHost, portStr, err := net.SplitHostPort(outbound.Address)
	if err != nil {
		return "", 0, err
	}
	proxyPort, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, err
	}
	return proxyHost, proxyPort, nil
}

func dialViaProxyDevice(outbound *config.Outbound, host string, port int, header []byte) (net.Conn, packet.PacketSender, error) {
	proxyHost, proxyPort, err := parseProxyHostPort(outbound)
	if err != nil {
		return nil, nil, err
	}
	conn, _, err := DialTCP(outbound.DeviceOutbound, proxyHost, proxyPort, nil, 0, 0)
	if err != nil {
		return nil, nil, err
	}
	conn, err = Handshake(outbound, conn, nil, host, port)
	if err != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, nil, err
	}
	if len(header) > 0 {
		if _, err = conn.Write(header); err != nil {
			conn.Close()
			return nil, nil, err
		}
	}
	return conn, nil, nil
}

func dialTunnel(outbound *config.Outbound, raddrs []*net.TCPAddr, host string, port int, header []byte, offset, length int) (net.Conn, packet.PacketSender, error) {
	return dialWithBadFakeRetry(outbound, host, header, func() (net.Conn, packet.PacketSender, error) {
		return dialTunnelOnce(outbound, raddrs, host, port, header, offset, length)
	})
}

const happyEyeballsDelay = 250 * time.Millisecond

func staggeredDial[T any](
	ctx context.Context,
	candidates []T,
	dialFn func(context.Context, T) (net.Conn, error),
) (net.Conn, error) {
	if len(candidates) == 0 {
		return nil, errors.New("no dial candidates")
	}
	if len(candidates) == 1 {
		return dialFn(ctx, candidates[0])
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type dialRes struct {
		conn net.Conn
		err  error
	}
	resCh := make(chan dialRes, len(candidates))
	launched := 0
	finished := 0
	var lastErr error

	launch := func(cand T) {
		launched++
		go func() {
			c, err := dialFn(raceCtx, cand)
			if err == nil && raceCtx.Err() != nil {
				_ = c.Close()
				resCh <- dialRes{err: raceCtx.Err()}
				return
			}
			resCh <- dialRes{conn: c, err: err}
		}()
	}

	launch(candidates[0])
	timer := time.NewTimer(happyEyeballsDelay)
	defer timer.Stop()

	for finished < launched || (launched < len(candidates) && raceCtx.Err() == nil) {
		var tickCh <-chan time.Time
		if launched < len(candidates) && raceCtx.Err() == nil {
			tickCh = timer.C
		}
		select {
		case r := <-resCh:
			finished++
			if r.err == nil && r.conn != nil {
				cancel()
				// Drain any winner that raced concurrently.
				go func(rem int) {
					for range rem {
						if extra := <-resCh; extra.conn != nil {
							_ = extra.conn.Close()
						}
					}
				}(launched - finished)
				return r.conn, nil
			}
			lastErr = r.err
			if launched < len(candidates) && raceCtx.Err() == nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				launch(candidates[launched])
				if launched < len(candidates) {
					timer.Reset(happyEyeballsDelay)
				}
			}
		case <-tickCh:
			if launched < len(candidates) && raceCtx.Err() == nil {
				launch(candidates[launched])
				if launched < len(candidates) {
					timer.Reset(happyEyeballsDelay)
				}
			}
		}
	}
	return nil, lastErr
}

func dialTunnelOnce(outbound *config.Outbound, raddrs []*net.TCPAddr, host string, port int, header []byte, offset, length int) (net.Conn, packet.PacketSender, error) {
	ep := outbound.TunnelEndpoint()
	if ep == nil {
		return nil, nil, errors.New("tunnel outbound not initialized")
	}

	tcpHint := outbound.Hints.TCP
	dualStack := outbound.UsesDualStackTunnel()
	isProxy := outbound.IsProxyProtocol()
	useTFO := !dualStack && !isProxy && tcpHint&config.TCPHintTFO != 0 && len(header) > 0
	useInjection := !dualStack && tcpHint&(config.TCPHintInject|config.TCPHintRandFlow) != 0
	dialCfg := outbound.DialConfig()
	timeout := time.Millisecond * time.Duration(outbound.Timeout)

	var tfoPayload []byte
	if useTFO {
		tfoLen := len(header)
		if tcpHint&config.TCPHintFrag != 0 && length > 0 {
			tfoLen = max(offset+length/2, 1)
		}
		tfoLen = min(tfoLen, safeMSS(outbound.MTU), len(header))
		tfoPayload = header[:tfoLen]
	}

	var (
		conn    net.Conn
		sender  packet.PacketSender
		tfoSent int
		lastErr error
	)
	raddrIndex := mathrand.IntN(len(raddrs))
	raddrsLen := len(raddrs)
	if !useTFO && (dualStack || (!useInjection && tcpHint == 0)) && raddrsLen > 1 {
		var eligible []netip.AddrPort
		for i := range raddrsLen {
			ap := netutil.TCPAddrPort(raddrs[(i+raddrIndex)%raddrsLen])
			if ap.IsValid() && outbound.TunnelAcceptsAddr(ap.Addr()) {
				eligible = append(eligible, ap)
			}
		}
		if len(eligible) > 0 {
			ctx := context.Background()
			var cancel context.CancelFunc
			if timeout > 0 {
				ctx, cancel = context.WithTimeout(ctx, timeout)
			}
			conn, lastErr = staggeredDial(ctx, eligible, func(dctx context.Context, ap netip.AddrPort) (net.Conn, error) {
				return ep.DialTCP(dctx, ap)
			})
			if cancel != nil {
				cancel()
			}
		}
	} else {
		for i := range raddrsLen {
			raddr := raddrs[(i+raddrIndex)%raddrsLen]
			ap := netutil.TCPAddrPort(raddr)
			if !ap.IsValid() || !outbound.TunnelAcceptsAddr(ap.Addr()) {
				continue
			}

			ctx := context.Background()
			var cancel context.CancelFunc
			if timeout > 0 {
				ctx, cancel = context.WithTimeout(ctx, timeout)
			}
			if useTFO {
				conn, tfoSent, sender, lastErr = ep.DialTCPFastOpen(ctx, ap, dialCfg, tfoPayload)
			} else if !dualStack && (useInjection || tcpHint != 0) {
				conn, sender, lastErr = ep.DialTCPWithSender(ctx, ap, dialCfg)
			} else {
				conn, lastErr = ep.DialTCP(ctx, ap)
			}
			if cancel != nil {
				cancel()
			}
			if lastErr == nil {
				break
			}
		}
	}
	if conn == nil {
		if lastErr != nil {
			return nil, nil, lastErr
		}
		if dualStack {
			return nil, nil, errors.New("tunnel has no matching destination address")
		}
		return nil, nil, errors.New("tunnel requires an IPv6 destination")
	}

	if isProxy {
		var handshakeSender packet.PacketSender
		if useInjection {
			handshakeSender = sender
		}
		var err error
		conn, err = Handshake(outbound, conn, handshakeSender, host, port)
		if err != nil {
			if conn != nil {
				conn.Close()
			}
			return nil, nil, err
		}
		if outbound.IsHTTPSProxy() {
			if len(header) > 0 {
				if _, err = conn.Write(header); err != nil {
					conn.Close()
					return nil, nil, err
				}
			}
			return conn, nil, nil
		}
	}

	if useTFO {
		if tfoSent <= 0 {
			conn.Close()
			return nil, nil, packet.ErrFastOpenFailed
		}
		if tcpHint&config.TCPHintDelay != 0 {
			time.Sleep(time.Second)
		}
		if tfoSent < len(header) {
			if length > 0 {
				markRandFlow(sender, tcpHint, len(header)-tfoSent)
			}
			if _, err := conn.Write(header[tfoSent:]); err != nil {
				conn.Close()
				return nil, nil, err
			}
		}
		if useInjection && sender != nil {
			sender.AddTCPSeq(uint32(len(header) - tfoSent))
			return conn, sender, nil
		}
		return conn, nil, nil
	}

	if useInjection && sender != nil {
		if tcpHint&config.TCPHintDelay != 0 {
			time.Sleep(time.Second)
		}
		tunnelHint := tcpHint &^ (config.TCPHintTFO | config.TCPHintOOB)
		if len(header) > 0 {
			fakePayload, cut := buildFakePayload(header, offset, length, tunnelHint, outbound.Hints.TLS)
			if length > 0 {
				markRandFlow(sender, tunnelHint, len(header))
			}
			if err := writeInjectionPayload(sender, conn, header, fakePayload, offset, cut, tunnelHint, outbound.TTL, outbound.MTU); err != nil {
				conn.Close()
				return nil, nil, err
			}
		}
		return conn, sender, nil
	}

	if len(header) == 0 {
		return conn, nil, nil
	}
	innerTCPHint := tcpHint
	if outbound.Protocol == config.ProtocolConnectIP && outbound.ConnectIPUsesHTTP2() {
		innerTCPHint = 0
	}
	if err := writeTunnelPayload(conn, header, offset, length, innerTCPHint); err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, nil, nil
}

func writeTunnelPayload(conn net.Conn, header []byte, offset, length int, tcpHint uint32) error {
	if len(header) == 0 {
		return nil
	}
	if length == 0 || tcpHint&(config.TCPHintFrag|config.TCPHintRandFlow) == 0 {
		_, err := conn.Write(header)
		return err
	}
	if nd, ok := conn.(interface{ SetNoDelay(bool) error }); ok {
		_ = nd.SetNoDelay(true)
	}

	segOffset := 0
	cut := min(offset+length/2, len(header))
	if tcpHint&config.TCPHintFrag != 0 && cut > 4 {
		if _, err := conn.Write(header[:1]); err != nil {
			return err
		}
		if _, err := conn.Write(header[1:4]); err != nil {
			return err
		}
		segOffset = 4
	}
	if cut > segOffset {
		if _, err := conn.Write(header[segOffset:cut]); err != nil {
			return err
		}
	}
	if cut < len(header) {
		if _, err := conn.Write(header[cut:]); err != nil {
			return err
		}
	}
	return nil
}

func dialUserspace(outbound *config.Outbound, raddrs []*net.TCPAddr, host string, port int, header []byte, offset, length int) (net.Conn, packet.PacketSender, error) {
	var conn net.Conn
	var err error

	device := outbound.Device
	tcpHint := outbound.Hints.TCP
	tfo := tcpHint&config.TCPHintTFO != 0
	keepalive := tcpHint&config.TCPHintKeepAlive != 0
	timeout := time.Millisecond * time.Duration(outbound.Timeout)
	headerLen := len(header)
	if length == 0 {
		slog.Debug("dial userspace without host span", "offset", offset, "length", length, "headerLen", headerLen)
		tcpHint = 0
	}
	randFlow := tcpHint&config.TCPHintRandFlow != 0

	var raddr, laddr *net.TCPAddr
	raddrIndex := mathrand.IntN(len(raddrs))
	raddrsLen := len(raddrs)
	if raddrsLen > 1 && !tfo && !randFlow && outbound.MTU == 0 {
		ordered := make([]*net.TCPAddr, raddrsLen)
		for i := range raddrsLen {
			ordered[i] = raddrs[(i+raddrIndex)%raddrsLen]
		}
		ctx := context.Background()
		var cancel context.CancelFunc
		if timeout > 0 {
			ctx, cancel = context.WithTimeout(ctx, timeout)
		}
		conn, err = staggeredDial(ctx, ordered, func(dctx context.Context, target *net.TCPAddr) (net.Conn, error) {
			var local *net.TCPAddr
			if device != "" {
				var lerr error
				local, lerr = netutil.GetLocalTCPAddr(device, target.IP.To4() == nil)
				if lerr != nil {
					return nil, lerr
				}
			}
			d := net.Dialer{Timeout: timeout}
			if local != nil {
				d.LocalAddr = local
			}
			if keepalive {
				d.KeepAlive = 30 * time.Second
			}
			return d.DialContext(dctx, "tcp", target.String())
		})
		if cancel != nil {
			cancel()
		}
	} else {
		for i := range raddrsLen {
			raddr = raddrs[(i+raddrIndex)%raddrsLen]
			if device != "" {
				if laddr, err = netutil.GetLocalTCPAddr(device, raddr.IP.To4() == nil); err != nil {
					return nil, nil, err
				}
			}

			conn, err = packet.DialUserspace(laddr, raddr, 0, int(outbound.MTU), tfo, keepalive, randFlow, timeout)
			if err == nil || !netutil.IsNormalError(err) {
				break
			}
		}
	}

	if err != nil {
		return nil, nil, err
	}

	if tfo {
		conn, err = packet.EnsureFastOpen(conn, laddr, raddr, 0, int(outbound.MTU), keepalive, timeout)
		if err != nil {
			return nil, nil, err
		}
	}

	if outbound.Protocol != config.ProtocolDirect && outbound.Protocol != config.ProtocolRedirect && outbound.Protocol != config.ProtocolNAT64 {
		conn, err = Handshake(outbound, conn, nil, host, port)
		if err != nil {
			if conn != nil {
				conn.Close()
			}
			return nil, nil, err
		}
		if outbound.IsHTTPSProxy() {
			if headerLen > 0 {
				if _, err = conn.Write(header); err != nil {
					conn.Close()
					return nil, nil, err
				}
			}
			return conn, nil, nil
		}
	}

	if headerLen == 0 {
		return conn, nil, nil
	}

	if tfo {
		tfoLen := headerLen
		if tcpHint&config.TCPHintFrag != 0 {
			tfoLen = max(offset+length/2, 1)
		}
		tfoLen = min(tfoLen, safeMSS(outbound.MTU), headerLen)

		if randFlow {
			_ = setIPv6AutoFlowLabel(conn, true)
		}
		_, err = conn.Write(header[:tfoLen])
		if randFlow {
			_ = setIPv6AutoFlowLabel(conn, false)
		}
		if err != nil {
			conn.Close()
			return nil, nil, err
		}
		if tfoLen < headerLen {
			if _, err = conn.Write(header[tfoLen:]); err != nil {
				conn.Close()
				return nil, nil, err
			}
		}
		return conn, nil, nil
	}

	if err = writeUserspacePayload(conn, header, offset, length, tcpHint, outbound.TTL); err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, nil, nil
}

func writeUserspacePayload(conn net.Conn, header []byte, offset, length int, tcpHint uint32, ttl byte) error {
	headerLen := len(header)
	if headerLen == 0 {
		return nil
	}
	if length == 0 {
		_, err := conn.Write(header)
		return err
	}

	randFlow := tcpHint&config.TCPHintRandFlow != 0
	var flowActive bool
	nextFlow := func() {
		if !randFlow {
			return
		}
		flowActive = !flowActive
		_ = setIPv6AutoFlowLabel(conn, flowActive)
	}
	if randFlow {
		defer func() {
			if flowActive {
				_ = setIPv6AutoFlowLabel(conn, false)
			}
		}()
	}

	if tcpHint&config.TCPHintOOB != 0 {
		segOffset := 0
		cut := min(offset+length/2, headerLen)
		oob := []byte{0}
		var err error
		if tcpHint&config.TCPHintTTL != 0 && offset >= 0 && offset+2 <= cut {
			nextFlow()
			err = sendWithOption(conn, header[:offset], header[offset:offset+2], 0, int(ttl))
			if err == nil {
				nextFlow()
				err = sendWithOption(conn, header[offset+2:cut], oob, 0, 64)
			}
			segOffset = cut
		} else if tcpHint&config.TCPHintFrag != 0 && cut > 1 {
			nextFlow()
			if _, err = conn.Write(header[:1]); err == nil {
				time.Sleep(time.Millisecond)
				nextFlow()
				err = sendWithOption(conn, header[1:cut], oob, 0, 0)
			}
			segOffset = cut
		} else if cut > 0 {
			nextFlow()
			err = sendWithOption(conn, header[:cut], oob, 0, 0)
			segOffset = cut
		}

		if err == nil && segOffset < headerLen {
			nextFlow()
			_, err = conn.Write(header[segOffset:])
		}
		return err
	}

	if tcpHint&config.TCPHintTTL != 0 {
		fakePayload, cut := netutil.FakePayload(header, offset, length, tcpHint&config.TCPHintRand != 0)
		fakePayLen := min(len(fakePayload), cut)

		nextFlow()
		if err := packet.SendWithFakePayload(conn, fakePayload[:fakePayLen], header[:fakePayLen], tcpHint, int(ttl)); err != nil {
			return err
		}
		if fakePayLen < headerLen {
			nextFlow()
			if _, err := conn.Write(header[fakePayLen:]); err != nil {
				return err
			}
		}
		return nil
	}

	if tcpHint&config.TCPHintFrag != 0 {
		segOffset := 0
		cut := offset + length/2
		var err error
		if cut > 4 {
			nextFlow()
			if err = sendWithOption(conn, header[:1], nil, randomFragTOS(), 0); err == nil {
				nextFlow()
				err = sendWithOption(conn, header[1:4], nil, randomFragTOS(), 0)
			}
			segOffset += 4
		}
		if err == nil {
			nextFlow()
			err = sendWithOption(conn, header[segOffset:cut], nil, randomFragTOS(), 0)
		}
		if err == nil {
			nextFlow()
			err = sendWithOption(conn, header[cut:], nil, randomFragTOS(), 0)
		}
		return err
	}

	if randFlow {
		cut := min(offset+length/2, headerLen)
		if cut > 0 && cut < headerLen {
			nextFlow()
			if _, err := conn.Write(header[:cut]); err != nil {
				return err
			}
			nextFlow()
			_, err := conn.Write(header[cut:])
			return err
		}
	}

	nextFlow()
	_, err := conn.Write(header)
	return err
}

func randomFragTOS() int {
	return (mathrand.IntN(63) + 1) << 2
}

func sendMagicPacket(sender packet.PacketSender, payload []byte, tcpHint uint32, ttl uint8, count int, mtu uint16) error {
	mss := uint32(safeMSS(mtu))
	var segment uint32
	totalLen := uint32(len(payload))
	initSeq := sender.Seq()
	for totalLen-segment > mss {
		if err := sender.SendModifiedPacket(payload[segment:segment+mss], tcpHint, ttl, count); err != nil {
			return err
		}
		segment += mss
		sender.AddTCPSeq(mss)
		if tcpHint&config.TCPHintRace == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	err := sender.SendModifiedPacket(payload[segment:], tcpHint, ttl, count)
	sender.SetSeq(initSeq)
	if tcpHint&config.TCPHintRace == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	return err
}

func writeOFOPayload(sender packet.PacketSender, conn net.Conn, b, fakePayload []byte, segOffset, offset, cut, mss int, useOOB bool) error {
	var oobDelta int
	if useOOB {
		oobDelta = 1
	}
	if offset <= 0 || offset >= cut || mss <= cut-offset+oobDelta {
		if _, err := conn.Write(b[segOffset:]); err != nil {
			return err
		}
		sender.AddTCPSeq(uint32(len(b)))
		return nil
	}

	ofoEnd := min(len(b), offset+mss-oobDelta)
	halfFake := make([]byte, ofoEnd-offset+oobDelta)
	copy(halfFake, fakePayload[offset:cut])
	copy(halfFake[cut-offset+oobDelta:], b[cut:ofoEnd])

	initSeq := sender.Seq()
	sender.SetSeq(initSeq + uint32(offset))
	err := sender.SendModifiedPacket(halfFake, config.TCPHintNone, 64, 1)
	sender.SetSeq(initSeq)
	if err != nil {
		return err
	}
	time.Sleep(10 * time.Millisecond)

	if cut > mss && offset-2 > segOffset {
		if _, err := conn.Write(b[segOffset : offset-2]); err != nil {
			return err
		}
		segOffset = offset - 2
	}
	if useOOB {
		if err := sendWithOption(conn, b[segOffset:cut], []byte{0}, 0, 0); err != nil {
			return err
		}
	} else {
		if _, err := conn.Write(b[segOffset:cut]); err != nil {
			return err
		}
	}
	if cut < ofoEnd {
		if _, err := conn.Write(fakePayload[cut:ofoEnd]); err != nil {
			return err
		}
	}
	if ofoEnd < len(b) {
		if _, err := conn.Write(b[ofoEnd:]); err != nil {
			return err
		}
	}
	sender.AddTCPSeq(uint32(len(b) + oobDelta))
	return nil
}

func buildFakePayload(header []byte, offset, length int, tcpHint, tlsHint uint32) ([]byte, int) {
	fakePayload, cut := netutil.FakePayload(header, offset, length, tcpHint&config.TCPHintRand != 0)
	if tlsHint&config.TLSHintBadFake != 0 && len(fakePayload) >= 9 && fakePayload[0] == 0x16 && fakePayload[5] == 0x01 {
		// Keep all lengths valid and replace cipher_suites with GREASE (0x0a0a) so the ClientHello
		// looks well-formed on the wire yet forces TLS servers to reply with fatal handshake_failure (40).
		if len(fakePayload) >= 46 {
			sidLen := int(fakePayload[43])
			csOff := 44 + sidLen
			if csOff+2 <= len(fakePayload) {
				csLen := int(fakePayload[csOff])<<8 | int(fakePayload[csOff+1])
				if csLen >= 2 && csLen%2 == 0 && csOff+2+csLen <= len(fakePayload) {
					for i := csOff + 2; i < csOff+2+csLen; i += 2 {
						fakePayload[i], fakePayload[i+1] = 0x0a, 0x0a
					}
					return fakePayload, cut
				}
			}
		}
		// Fallback for truncated/unusual ClientHello layouts: corrupt handshake length -> decode_error (50).
		fakePayload[6], fakePayload[7], fakePayload[8] = 0x00, 0x00, 0x01
	}
	return fakePayload, cut
}

func writeInjectionPayload(sender packet.PacketSender, conn net.Conn, b, fakePayload []byte, offset, cut int, tcpHint uint32, ttl uint8, mtu uint16) error {
	const count = 1
	cut = min(cut, len(b))
	useDF := tcpHint&config.TCPHintDF != 0 && tcpHint&(config.TCPHintReverse|config.TCPHintOFO|config.TCPHintOOB|config.TCPHintFrag) == 0

	fakeCount := count
	if useDF {
		fakeCount = 2
	}
	if tcpHint&config.TCPHintFake != 0 {
		if err := sendMagicPacket(sender, fakePayload, tcpHint, ttl, fakeCount, mtu); err != nil {
			return err
		}
	}

	if useDF {
		if _, err := conn.Write(b); err != nil {
			return err
		}
		sender.AddTCPSeq(uint32(len(b)))
	} else {
		segOffset := 0
		if tcpHint&config.TCPHintFrag != 0 && cut > 4 && (tcpHint&config.TCPHintOFO == 0 || offset > 4) {
			segOffset = 4
			if _, err := conn.Write(b[:1]); err != nil {
				return err
			}
			if _, err := conn.Write(b[1:4]); err != nil {
				return err
			}
		}

		if tcpHint&config.TCPHintOFO != 0 {
			useOOB := tcpHint&config.TCPHintOOB != 0 && cut > segOffset
			if err := writeOFOPayload(sender, conn, b, fakePayload, segOffset, offset, cut, safeMSS(mtu), useOOB); err != nil {
				return err
			}
		} else {
			useOOB := tcpHint&config.TCPHintOOB != 0 && cut > segOffset
			var oobDelta uint32
			if useOOB {
				oobDelta = 1
			}
			writeFirstHalf := func() error {
				if useOOB {
					return sendWithOption(conn, b[segOffset:cut], []byte{0}, 0, 0)
				}
				_, err := conn.Write(b[segOffset:cut])
				return err
			}

			if tcpHint&config.TCPHintReverse != 0 {
				sender.AddTCPSeq(uint32(cut) + oobDelta)
				if err := sendMagicPacket(sender, b[cut:], config.TCPHintNone, 64, count, mtu); err != nil {
					return err
				}

				if err := writeFirstHalf(); err != nil {
					return err
				}

				if _, err := conn.Write(fakePayload[cut:]); err != nil {
					return err
				}

				sender.AddTCPSeq(uint32(len(b) - cut))
			} else {
				if err := writeFirstHalf(); err != nil {
					return err
				}

				if tcpHint&config.TCPHintFake != 0 {
					if err := sendMagicPacket(sender, fakePayload, tcpHint, ttl, count, mtu); err != nil {
						return err
					}
				}

				if _, err := conn.Write(b[cut:]); err != nil {
					return err
				}

				sender.AddTCPSeq(uint32(len(b)) + oobDelta)
			}
		}
	}

	if tcpHint&config.TCPHintSAT != 0 && tcpHint&config.TCPHintFake != 0 {
		satPayload := make([]byte, len(fakePayload))
		if _, err := rand.Read(satPayload); err != nil {
			return err
		}
		return sendMagicPacket(sender, satPayload, tcpHint, ttl, 2, mtu)
	}

	return nil
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixConn) WriteTo(w io.Writer) (int64, error) {
	var written int64
	if len(c.prefix) > 0 {
		n, err := w.Write(c.prefix)
		written += int64(n)
		c.prefix = c.prefix[n:]
		if err != nil {
			return written, err
		}
	}
	n, err := io.Copy(w, c.Conn)
	return written + n, err
}

func (c *prefixConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.Conn, r)
}

func (c *prefixConn) SyscallConn() (syscall.RawConn, error) {
	sc, ok := c.Conn.(syscall.Conn)
	if !ok {
		return nil, errors.New("underlying connection does not support SyscallConn")
	}
	return sc.SyscallConn()
}

func (c *prefixConn) SetNoDelay(noDelay bool) error {
	if nd, ok := c.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return nd.SetNoDelay(noDelay)
	}
	return nil
}

func isTLSFatalHandshakeAlert(b []byte) bool {
	// Plaintext TLS Fatal Alert: handshake_failure (40), illegal_parameter (47), decode_error (50), protocol_version (70).
	if len(b) < 7 || b[0] != 0x15 || b[1] != 0x03 || b[3] != 0x00 || b[4] != 0x02 || b[5] != 0x02 {
		return false
	}
	switch b[6] {
	case 40, 47, 50, 70:
		return true
	default:
		return false
	}
}

func dialWithBadFakeRetry(
	outbound *config.Outbound,
	host string,
	b []byte,
	dialOnce func() (net.Conn, packet.PacketSender, error),
) (net.Conn, packet.PacketSender, error) {
	const maxBadFakeRetries = 5
	retryOnAlert := outbound.Hints.TLS&config.TLSHintBadFake != 0 && len(b) >= 9 && b[0] == 0x16 && b[5] == 0x01
	attempts := 1
	if retryOnAlert {
		attempts += maxBadFakeRetries
	}

	var (
		conn   net.Conn
		sender packet.PacketSender
		err    error
	)
	for attempt := range attempts {
		conn, sender, err = dialOnce()
		if err != nil || !retryOnAlert {
			return conn, sender, err
		}

		timeout := time.Millisecond * time.Duration(outbound.Timeout)
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		var peek [512]byte
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, readErr := conn.Read(peek[:])
		_ = conn.SetReadDeadline(time.Time{})

		if n > 0 && isTLSFatalHandshakeAlert(peek[:n]) && attempt+1 < attempts {
			slog.Debug("tls-bad-fake triggered fatal TLS alert, retrying", "host", host, "alert", peek[6], "attempt", attempt+1)
			conn.Close()
			continue
		}
		if n > 0 {
			conn = &prefixConn{Conn: conn, prefix: append([]byte(nil), peek[:n]...)}
		}
		if readErr != nil && n == 0 {
			conn.Close()
			return nil, nil, readErr
		}
		return conn, sender, nil
	}
	return conn, sender, err
}

func dialWithInjection(outbound *config.Outbound, backend packet.Backend, raddrs []*net.TCPAddr, host string, port int, b []byte, offset, length int) (net.Conn, packet.PacketSender, error) {
	return dialWithBadFakeRetry(outbound, host, b, func() (net.Conn, packet.PacketSender, error) {
		return dialWithInjectionOnce(outbound, backend, raddrs, host, port, b, offset, length)
	})
}

func dialWithInjectionOnce(outbound *config.Outbound, backend packet.Backend, raddrs []*net.TCPAddr, host string, port int, b []byte, offset, length int) (net.Conn, packet.PacketSender, error) {
	var conn net.Conn
	var err error

	errNoConn := errors.New("connection does not exist")
	device := outbound.Device
	tcpHint := outbound.Hints.TCP

	startTime := time.Now()

	var (
		fakePayload []byte
		cut         int
		tfoPayload  []byte
	)
	if tcpHint&config.TCPHintTFO != 0 {
		if offset == 0 {
			length = len(b)
		}
		cut = offset + length/2
		if len(b) > 0 {
			tfoLen := len(b)
			if tcpHint&config.TCPHintFrag != 0 {
				tfoLen = max(cut, 1)
			}
			tfoLen = min(tfoLen, safeMSS(outbound.MTU), len(b))
			tfoPayload = b[:tfoLen]
		}
		fakePayload = make([]byte, len(b))
		copy(fakePayload, b)
	} else {
		fakePayload, cut = buildFakePayload(b, offset, length, tcpHint, outbound.Hints.TLS)
	}

	var (
		synPacket   *packet.ConnectionInfo
		dialedLAddr *net.TCPAddr
		dialedRAddr *net.TCPAddr
	)
	for _, raddr := range raddrs {
		laddr, err := netutil.GetLocalTCPAddr(device, raddr.IP.To4() == nil)
		if err != nil {
			return nil, nil, errors.New("invalid device")
		}

		conn, synPacket, err = backend.DialConnInfo(laddr, raddr, outbound.DialConfig(), tfoPayload)
		if err != nil {
			if netutil.IsNormalError(err) {
				continue
			}
			return nil, nil, err
		}

		dialedLAddr = laddr
		dialedRAddr = raddr
		break
	}

	if synPacket == nil {
		if conn != nil {
			conn.Close()
		}
		return nil, nil, errNoConn
	}

	if tcpHint&config.TCPHintTFO != 0 && len(tfoPayload) > 0 && !synPacket.TFOInjected() {
		conn.Close()
		time.Sleep(50 * time.Millisecond)

		conn, synPacket, err = backend.DialConnInfo(dialedLAddr, dialedRAddr, outbound.DialConfig(), tfoPayload)
		if err != nil {
			return nil, nil, err
		}
		if synPacket == nil || !synPacket.TFOInjected() {
			if conn != nil {
				conn.Close()
			}
			return nil, nil, packet.ErrFastOpenFailed
		}
	}

	slog.Debug("injection dial connected", "host", host, "remote", conn.RemoteAddr(), "elapsed", time.Since(startTime))

	if tcpHint&config.TCPHintDelay != 0 {
		time.Sleep(time.Second)
	}

	synPacket.AddTCPSeq(1)

	sender := packet.NewBackendSender(backend, synPacket)
	if outbound.Protocol != 0 {
		conn, err = Handshake(outbound, conn, sender, host, port)
		if err != nil {
			if conn != nil {
				conn.Close()
			}
			return nil, nil, err
		}
		if outbound.IsHTTPSProxy() {
			conn.Write(b)
			return conn, sender, nil
		}
	}

	if len(b) > 0 {
		if tcpHint&config.TCPHintTFO != 0 {
			if len(tfoPayload) < len(b) {
				if length > 0 {
					markRandFlow(sender, tcpHint, len(b)-len(tfoPayload))
				}
				if _, err = conn.Write(b[len(tfoPayload):]); err != nil {
					conn.Close()
					return nil, nil, err
				}
			}
			sender.AddTCPSeq(uint32(len(b) - len(tfoPayload)))
		} else {
			if length > 0 {
				markRandFlow(sender, tcpHint, randFlowSeqLen(len(b), offset, cut, tcpHint))
			}
			if err = writeInjectionPayload(sender, conn, b, fakePayload, offset, cut, tcpHint, outbound.TTL, outbound.MTU); err != nil {
				conn.Close()
				return nil, nil, err
			}
		}
	}

	return conn, sender, err
}

func keepUserspace(outbound *config.Outbound, client, conn net.Conn) {
	tcpHint := outbound.Hints.TCP
	errCh := make(chan error, 2)

	go func() {
		bufPtr := netutil.GetCopyBuf()
		defer netutil.PutCopyBuf(bufPtr)
		b := *bufPtr
		for {
			n, err := client.Read(b)
			if err != nil {
				conn.Close()
				errCh <- err
				return
			}

			chunk := b[:n]
			offset, length := tlsutil.GetRequestHost(chunk)
			if outbound.UsesTunnel() {
				err = writeTunnelPayload(conn, chunk, offset, length, tcpHint)
			} else {
				err = writeUserspacePayload(conn, chunk, offset, length, tcpHint, outbound.TTL)
			}
			if err != nil {
				conn.Close()
				errCh <- err
				return
			}
		}
	}()

	go func() {
		_, err := io.Copy(client, conn)
		errCh <- err
	}()

	<-errCh
}

func keep(outbound *config.Outbound, client, conn net.Conn, sender packet.PacketSender) {
	tcpHint := outbound.Hints.TCP &^ config.TCPHintTFO
	if outbound.UsesTunnel() {
		tcpHint &^= config.TCPHintOOB
	}
	zeroFake := make([]byte, safeMSS(outbound.MTU))
	errCh := make(chan error, 2)

	go func() {
		bufPtr := netutil.GetCopyBuf()
		defer netutil.PutCopyBuf(bufPtr)
		b := *bufPtr
		for {
			n, err := client.Read(b)
			if err != nil {
				conn.Close()
				errCh <- err
				return
			}

			chunk := b[:n]
			if offset, length := tlsutil.GetRequestHost(chunk); length > 0 {
				fakePayload, cut := buildFakePayload(chunk, offset, length, tcpHint, outbound.Hints.TLS)
				markRandFlow(sender, tcpHint, randFlowSeqLen(len(chunk), offset, cut, tcpHint))
				if err = writeInjectionPayload(sender, conn, chunk, fakePayload, offset, cut, tcpHint, outbound.TTL, outbound.MTU); err != nil {
					conn.Close()
					errCh <- err
					return
				}
				continue
			}

			if tcpHint&config.TCPHintFake != 0 {
				fakeLen := min(n, len(zeroFake))
				if err = sender.SendModifiedPacket(zeroFake[:fakeLen], tcpHint, outbound.TTL, 2); err != nil {
					conn.Close()
					errCh <- err
					return
				}
			}
			if _, err = conn.Write(chunk); err != nil {
				conn.Close()
				errCh <- err
				return
			}
			sender.AddTCPSeq(uint32(n))
		}
	}()

	go func() {
		_, err := io.Copy(client, conn)
		errCh <- err
	}()

	<-errCh
}
