package socksproxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/quic"
)

type uotSessionKey struct {
	host string
	port int
}

// Both slices borrow buf until the next read. Clone any data kept by a session.
func readUoTFrame(conn io.Reader, buf []byte) (header, payload []byte, err error) {
	if len(buf) < 3 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	if _, err = io.ReadFull(conn, buf[:3]); err != nil {
		return nil, nil, err
	}
	msgLen := int(binary.BigEndian.Uint16(buf[0:2]))
	hdrLen := int(buf[2])
	end := hdrLen + msgLen
	if msgLen > quic.UDPPacketSize || hdrLen < 5 || end > len(buf) {
		return nil, nil, io.ErrUnexpectedEOF
	}
	if _, err = io.ReadFull(conn, buf[3:end]); err != nil {
		return nil, nil, err
	}
	return buf[:hdrLen:hdrLen], buf[hdrLen:end:end], nil
}

func parseUoTTarget(header []byte) (host string, port int, outbound *config.Outbound) {
	if len(header) < 5 {
		return "", 0, nil
	}
	hdrLen := int(header[2])
	if hdrLen > len(header) {
		return "", 0, nil
	}

	var addr net.IP
	var domain string
	switch header[3] {
	case 0x01: // IPv4
		if hdrLen < 10 {
			return "", 0, nil
		}
		addr = net.IP(header[4:8])
		port = int(binary.BigEndian.Uint16(header[8:10]))
	case 0x03: // Domain
		addrLen := int(header[4])
		if hdrLen < 7+addrLen {
			return "", 0, nil
		}
		domain = string(header[5 : 5+addrLen])
		port = int(binary.BigEndian.Uint16(header[5+addrLen:]))
	case 0x04: // IPv6
		if hdrLen < 22 {
			return "", 0, nil
		}
		addr = net.IP(header[4:20])
		port = int(binary.BigEndian.Uint16(header[20:22]))
	default:
		return "", 0, nil
	}

	host, outbound = getUDPTarget(addr, domain)
	if outbound == nil {
		return "", 0, nil
	}
	return host, port, outbound
}

func writeUoTFrame(conn net.Conn, header, payload, scratch []byte) error {
	hdrLen := len(header)
	if hdrLen < 5 || len(payload) > quic.UDPPacketSize || hdrLen+len(payload) > len(scratch) {
		return io.ErrShortBuffer
	}
	frame := scratch[:hdrLen+len(payload)]
	copy(frame, header)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[hdrLen:], payload)
	_, err := conn.Write(frame)
	return err
}

type uotSession struct {
	proxy.UDPSession
	header atomic.Pointer[[]byte]
}

type uotPending struct {
	quic.Pending
	dialHost string
	port     int
	outbound *config.Outbound
}

type uotConn struct {
	client   net.Conn
	writeMu  sync.Mutex
	mu       sync.Mutex
	closed   bool
	sessions map[uotSessionKey]*uotSession
	pending  map[uotSessionKey]*uotPending
}

func (state *uotConn) closeAll() {
	state.mu.Lock()
	state.closed = true
	conns := make([]net.Conn, 0, len(state.sessions))
	for k, sess := range state.sessions {
		if sess != nil && sess.Conn != nil {
			conns = append(conns, sess.Conn)
		}
		delete(state.sessions, k)
	}
	clear(state.pending)
	state.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (state *uotConn) runSession(key uotSessionKey, session *uotSession) {
	const prefix = 255 // maximum one-byte header length
	bufPtr := netutil.GetUDPBuf()
	defer netutil.PutUDPBuf(bufPtr)
	buf := *bufPtr
	defer func() {
		state.mu.Lock()
		if cur, ok := state.sessions[key]; ok && cur == session {
			delete(state.sessions, key)
		}
		state.mu.Unlock()
		session.Conn.Close()
	}()

	dl := netutil.NewDeadlineThrottler(2 * time.Minute)
	_ = dl.ForceRead(session.Conn)
	for {
		n, err := session.Conn.Read(buf[prefix : prefix+quic.UDPPacketSize])
		if err != nil {
			return
		}
		_ = dl.RefreshRead(session.Conn)
		reply := session.RewriteServer(buf[prefix : prefix+n])

		hdrPtr := session.header.Load()
		header := *hdrPtr

		state.writeMu.Lock()
		err = writeUoTFrame(state.client, header, reply, buf[prefix-len(header):])
		state.writeMu.Unlock()
		if err != nil {
			return
		}
	}
}

func (state *uotConn) sweepExpiredPendingLocked(now time.Time) {
	for k, p := range state.pending {
		if p.Expired(now) {
			delete(state.pending, k)
		}
	}
}

func (state *uotConn) startSession(key uotSessionKey, header []byte, host string, port int, outbound *config.Outbound, initialDatagrams [][]byte, srcAddr net.Addr) error {
	if len(initialDatagrams) == 0 {
		return nil
	}

	state.mu.Lock()
	if state.closed {
		state.mu.Unlock()
		return net.ErrClosed
	}
	if _, ok := state.sessions[key]; ok {
		state.mu.Unlock()
		return nil
	}
	if len(state.sessions)+len(state.pending) >= quic.PendingLimit {
		state.sweepExpiredPendingLocked(time.Now())
	}
	if len(state.sessions)+len(state.pending) >= quic.PendingLimit {
		state.mu.Unlock()
		slog.Warn("Socks(UDP) session limit", "src", srcAddr)
		return nil
	}
	state.mu.Unlock()

	conn, err := proxy.DialUDP(outbound, host, port)
	if err != nil {
		slog.Error("Socks(UDP) dial failed", "host", host, "port", port, "err", err)
		return err
	}

	hdrCopy := bytes.Clone(header)
	session := &uotSession{
		UDPSession: proxy.NewUDPSession(conn, outbound),
	}
	session.header.Store(&hdrCopy)
	if err = session.WriteZeroPadding(); err != nil {
		conn.Close()
		return err
	}

	state.mu.Lock()
	if state.closed {
		state.mu.Unlock()
		conn.Close()
		return net.ErrClosed
	}
	state.sessions[key] = session
	state.mu.Unlock()

	go state.runSession(key, session)

	if err = session.FlushInitial(initialDatagrams); err != nil {
		state.mu.Lock()
		if cur, ok := state.sessions[key]; ok && cur == session {
			delete(state.sessions, key)
		}
		state.mu.Unlock()
		conn.Close()
		slog.Error("Socks(UDP) flush initial failed", "host", host, "port", port, "err", err)
		return err
	}

	slog.Info("Socks(UDP)", "src", srcAddr, "host", host, "port", port, "outbound", outbound, "initials", len(initialDatagrams))
	return nil
}

func (state *uotConn) continuePending(key uotSessionKey, pending *uotPending, header, payload []byte, now time.Time, srcAddr net.Addr) error {
	state.mu.Lock()
	if state.pending[key] != pending {
		state.mu.Unlock()
		return nil
	}
	if pending.Expired(now) {
		delete(state.pending, key)
		state.mu.Unlock()
		slog.Debug("Socks(UDP) Initial timeout", "src", srcAddr, "host", pending.dialHost, "port", pending.port)
		return nil
	}
	state.mu.Unlock()

	datagrams, waiting, err := pending.Accumulate(payload, now)
	if err != nil {
		state.mu.Lock()
		delete(state.pending, key)
		state.mu.Unlock()
		slog.Debug("Socks(UDP) Initial collect failed", "err", err)
		return nil
	}
	if waiting {
		packetCount, contiguous := pending.Stats()
		slog.Debug("Socks(UDP) waiting ClientHello", "src", srcAddr, "host", pending.dialHost, "port", pending.port,
			"packets", packetCount, "contiguous", contiguous)
		return nil
	}

	state.mu.Lock()
	delete(state.pending, key)
	state.mu.Unlock()
	return state.startSession(key, header, pending.dialHost, pending.port, pending.outbound, datagrams, srcAddr)
}

func (state *uotConn) handleFrame(header, payload []byte, srcAddr net.Addr) error {
	host, port, outbound := parseUoTTarget(header)
	if outbound == nil || outbound.Hints.UDP&config.UDPHintAllow == 0 {
		return nil
	}
	key := uotSessionKey{host: host, port: port}

	state.mu.Lock()
	if session, ok := state.sessions[key]; ok {
		// The first two bytes are replaced with the reply length on write.
		if curHdr := *session.header.Load(); !bytes.Equal(curHdr[2:], header[2:]) {
			hdrCopy := bytes.Clone(header)
			session.header.Store(&hdrCopy)
		}
		state.mu.Unlock()
		return session.WriteUpstream(payload)
	}

	now := time.Now()
	if pending, ok := state.pending[key]; ok {
		state.mu.Unlock()
		return state.continuePending(key, pending, header, payload, now, srcAddr)
	}
	state.mu.Unlock()

	if outbound.Hints.QUIC&config.QUICHintFrag != 0 && quic.IsInitialDatagram(payload) {
		state.mu.Lock()
		if len(state.sessions)+len(state.pending) >= quic.PendingLimit {
			state.sweepExpiredPendingLocked(now)
		}
		if len(state.sessions)+len(state.pending) >= quic.PendingLimit {
			state.mu.Unlock()
			slog.Warn("Socks(UDP) pending session limit", "src", srcAddr)
			return nil
		}
		pending := &uotPending{
			dialHost: host,
			port:     port,
			outbound: outbound,
		}
		state.pending[key] = pending
		state.mu.Unlock()
		return state.continuePending(key, pending, header, payload, now, srcAddr)
	}

	return state.startSession(key, header, host, port, outbound, [][]byte{bytes.Clone(payload)}, srcAddr)
}

func udpRedirect(client net.Conn) error {
	defer client.Close()

	state := &uotConn{
		client:   client,
		sessions: make(map[uotSessionKey]*uotSession),
		pending:  make(map[uotSessionKey]*uotPending),
	}
	defer state.closeAll()
	srcAddr := client.RemoteAddr()
	br := bufio.NewReaderSize(client, 32*1024)
	bufPtr := netutil.GetUDPBuf()
	defer netutil.PutUDPBuf(bufPtr)
	buf := *bufPtr

	for {
		header, payload, err := readUoTFrame(br, buf)
		if err != nil {
			return err
		}
		if err = state.handleFrame(header, payload, srcAddr); err != nil {
			return err
		}
	}
}
