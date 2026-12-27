package socksproxy

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/resolver"
)

func interceptDNSUDP(local *net.UDPConn, srcAddr netip.AddrPort, header, request []byte) {
	if len(header) == 0 {
		return
	}

	response, ok := processDNSRequest(request)
	if !ok {
		return
	}

	packet := slices.Concat(header, response)
	if _, err := local.WriteToUDPAddrPort(packet, srcAddr); err != nil {
		slog.Error("Socks(DNS) write failed", "err", err)
	}
}

func processDNSRequest(request []byte) ([]byte, bool) {
	if len(request) < 12 {
		return nil, false
	}

	qname, _, _ := dns.GetQName(request)
	if qname == "" {
		return nil, false
	}

	dnsRequest := bytes.Clone(request)
	_, response := resolver.NSRequest(dnsRequest, true)
	if len(response) == 0 {
		response = dns.BuildServfail(dnsRequest)
	}
	return response, true
}

func interceptDNSTCP(client net.Conn) {
	const idleTimeout = 10 * time.Second
	var length [2]byte
	for {
		_ = client.SetReadDeadline(time.Now().Add(idleTimeout))
		if _, err := io.ReadFull(client, length[:]); err != nil {
			return
		}

		requestLen := int(binary.BigEndian.Uint16(length[:]))
		if requestLen < 12 || requestLen > socksDNSMaxMessageSize {
			return
		}
		request := make([]byte, requestLen)
		if _, err := io.ReadFull(client, request); err != nil {
			return
		}

		response, ok := processDNSRequest(request)
		if !ok || len(response) > socksDNSMaxMessageSize {
			return
		}

		_ = client.SetWriteDeadline(time.Now().Add(idleTimeout))
		if err := writeDNSFrame(client, response); err != nil {
			return
		}
	}
}

func writeDNSFrame(client net.Conn, response []byte) error {
	frame := make([]byte, len(response)+2)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(response)))
	copy(frame[2:], response)

	for len(frame) > 0 {
		n, err := client.Write(frame)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}
