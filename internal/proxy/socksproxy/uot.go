package socksproxy

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/quic"
)

type uotSessionKey struct {
	host string
	port int
}

func readUoTFrame(conn net.Conn, buf []byte) (header, payload []byte, err error) {
	if _, err = io.ReadFull(conn, buf[:3]); err != nil {
		return nil, nil, err
	}
	msgLen := int(binary.BigEndian.Uint16(buf[0:2]))
	hdrLen := int(buf[2])
	if msgLen > quic.UDPPacketSize || hdrLen < 5 || hdrLen > len(buf) {
		return nil, nil, io.ErrUnexpectedEOF
	}
	if _, err = io.ReadFull(conn, buf[3:hdrLen]); err != nil {
		return nil, nil, err
	}
	header = bytes.Clone(buf[:hdrLen])
	payload = make([]byte, msgLen)
	if _, err = io.ReadFull(conn, payload); err != nil {
		return nil, nil, err
	}
	return header, payload, nil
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

func writeUoTFrame(conn net.Conn, header, payload []byte, mu *sync.Mutex) error {
	hdrLen := len(header)
	frame := make([]byte, hdrLen+len(payload))
	copy(frame, header)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[hdrLen:], payload)
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	_, err := conn.Write(frame)
	return err
}

type uotSession struct {
	proxy.UDPSession
	header []byte
}

type uotPending struct {
	quic.Pending
	header   []byte
	dialHost string
	port     int
	outbound *config.Outbound
}

type uotConn struct {
	client   net.Conn
	mu       sync.Mutex
	sessions map[uotSessionKey]*uotSession
	pending  map[uotSessionKey]*uotPending
}

func (state *uotConn) runSession(key uotSessionKey, session *uotSession) {
	buf := make([]byte, quic.UDPPacketSize)
	defer func() {
		state.mu.Lock()
		if cur, ok := state.sessions[key]; ok && cur == session {
			delete(state.sessions, key)
		}
		state.mu.Unlock()
		session.Conn.Close()
	}()

	session.Conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
	for {
		n, err := session.Conn.Read(buf)
		if err != nil {
			return
		}
		session.Conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		reply := session.RewriteServer(buf[:n])

		state.mu.Lock()
		header := bytes.Clone(session.header)
		state.mu.Unlock()

		if err := writeUoTFrame(state.client, header, reply, &state.mu); err != nil {
			return
		}
	}
}

func (state *uotConn) startSession(key uotSessionKey, header []byte, host string, port int, outbound *config.Outbound, initialDatagrams [][]byte, srcAddr net.Addr) error {
	if len(initialDatagrams) == 0 {
		return nil
	}

	state.mu.Lock()
	if _, ok := state.sessions[key]; ok {
		state.mu.Unlock()
		return nil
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

	session := &uotSession{
		UDPSession: proxy.NewUDPSession(conn, outbound),
		header:     bytes.Clone(header),
	}
	if err = session.WriteZeroPadding(); err != nil {
		conn.Close()
		return err
	}

	state.mu.Lock()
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

	if !quic.IsInitialDatagram(payload) {
		datagrams := pending.Datagrams()
		datagrams = append(datagrams, bytes.Clone(payload))
		state.mu.Lock()
		delete(state.pending, key)
		state.mu.Unlock()
		return state.startSession(key, header, pending.dialHost, pending.port, pending.outbound, datagrams, srcAddr)
	}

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
		session.header = bytes.Clone(header)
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
			state.mu.Unlock()
			slog.Warn("Socks(UDP) pending session limit", "src", srcAddr)
			return nil
		}
		pending := &uotPending{
			header:   bytes.Clone(header),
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
	srcAddr := client.RemoteAddr()
	buf := make([]byte, quic.UDPPacketSize+256)

	for {
		header, payload, err := readUoTFrame(client, buf)
		if err != nil {
			return err
		}
		if err = state.handleFrame(header, payload, srcAddr); err != nil {
			return err
		}
	}
}
