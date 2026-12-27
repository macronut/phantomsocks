package socksproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/socks5"
)

const (
	socksHandshakeTimeout  = 10 * time.Second
	socksDNSConcurrency    = 128
	socksDNSMaxMessageSize = 1<<16 - 1
)

var socks4Reject = [...]byte{0, 91, 0, 0, 0, 0, 0, 0}

// readSOCKS4Handshake keeps the 1500-byte handshake buffer isolated from Serve's
// stack frame so SOCKS5 connections never pay a heap-escaped buffer allocation.
func readSOCKS4Handshake(client net.Conn) (host string, addr net.IP, port int, reply []byte, ok bool) {
	var b [1500]byte
	b[0] = 0x04
	n, err := client.Read(b[1:])
	n++
	if err != nil || n < 3 {
		slog.Error("SOCKS4 read failed", "client", client.RemoteAddr(), "err", err)
		return "", nil, 0, nil, false
	}
	if n <= 8 || b[1] != 1 {
		_, _ = client.Write(socks4Reject[:])
		return "", nil, 0, nil, false
	}
	nullIdx := bytes.IndexByte(b[8:n], 0)
	if nullIdx < 0 {
		_, _ = client.Write(socks4Reject[:])
		return "", nil, 0, nil, false
	}
	userEnd := 8 + nullIdx
	port = int(binary.BigEndian.Uint16(b[2:4]))
	if b[4]|b[5]|b[6] == 0 && b[7] != 0 {
		hostEnd := bytes.IndexByte(b[userEnd+1:n], 0)
		if hostEnd <= 0 {
			_, _ = client.Write(socks4Reject[:])
			return "", nil, 0, nil, false
		}
		host = string(b[userEnd+1 : userEnd+1+hostEnd])
	} else {
		addr = net.IP(bytes.Clone(b[4:8]))
	}
	reply = []byte{0, 90, b[2], b[3], b[4], b[5], b[6], b[7]}
	return host, addr, port, reply, true
}

// Serve handles an inbound SOCKS4/SOCKS5 TCP connection.
func Serve(client net.Conn) {
	defer client.Close()

	var (
		cmd   byte = 1
		host  string
		addr  net.IP
		port  int
		ver   [1]byte
		reply []byte
		err   error
	)

	if err = client.SetReadDeadline(time.Now().Add(socksHandshakeTimeout)); err != nil {
		slog.Error("SOCKS set deadline failed", "client", client.RemoteAddr(), "err", err)
		return
	}
	if _, err = io.ReadFull(client, ver[:]); err != nil {
		slog.Error("SOCKS read version failed", "client", client.RemoteAddr(), "err", err)
		return
	}

	switch ver[0] {
	case 0x05:
		if err = socks5.ServerNegotiate(client); err != nil {
			slog.Error("SOCKS5 negotiate failed", "client", client.RemoteAddr(), "err", err)
			return
		}

		request, err := socks5.ReadRequest(client)
		if err != nil {
			if errors.Is(err, socks5.ErrAddrTypeNotSupported) {
				_, _ = client.Write(socks5.AddrReply(
					socks5.RepAddrTypeNotSupported,
					&net.TCPAddr{IP: net.IPv4zero},
				))
			}
			slog.Warn("invalid SOCKS5 request", "client", client.RemoteAddr(), "err", err)
			return
		}
		cmd, host, addr, port = request.Cmd, request.Host, request.Addr, request.Port
		reply = socks5.HandshakeReply(cmd, client)
	case 0x04:
		var ok bool
		host, addr, port, reply, ok = readSOCKS4Handshake(client)
		if !ok {
			return
		}
	default:
		slog.Warn("unknown SOCKS protocol", "client", client.RemoteAddr())
		return
	}

	if err = client.SetReadDeadline(time.Time{}); err != nil {
		slog.Error("SOCKS clear deadline failed", "client", client.RemoteAddr(), "err", err)
		return
	}
	if reply != nil {
		_, err = client.Write(reply)
	}
	if err != nil {
		slog.Error("SOCKS write reply failed", "err", err)
		return
	}

	switch cmd {
	case 1: // CONNECT
		if port == 53 {
			interceptDNSTCP(client)
			return
		}
		tcpAddr := net.TCPAddr{IP: addr, Port: port}
		proxy.TCPRedirect(client, &tcpAddr, host, nil)
	case 2: // BIND
		serveBind(client, host, addr, port)
	case 3: // UDP ASSOCIATE
		// the association lives as long as this connection is held open
		io.Copy(io.Discard, client)
	case 5: // UDP IN TCP
		udpRedirect(client)
	}
}
