package httpproxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/quic"
)

const connectUDPPrefix = "/.well-known/masque/udp/"

var dialConnectUDPUpstream = proxy.DialUDP

func parseConnectUDPTargetPath(rawPath string) (string, int, error) {
	pathOnly, _, _ := strings.Cut(rawPath, "?")
	if !strings.HasPrefix(pathOnly, connectUDPPrefix) {
		return "", 0, errors.New("path does not match /.well-known/masque/udp/{target_host}/{target_port}/")
	}
	rest := strings.TrimPrefix(pathOnly, connectUDPPrefix)
	rest = strings.TrimSuffix(rest, "/")
	rawHost, rawPort, ok := strings.Cut(rest, "/")
	if !ok || rawHost == "" || rawPort == "" || strings.Contains(rawPort, "/") {
		return "", 0, errors.New("invalid connect-udp target path")
	}
	host, err := url.PathUnescape(rawHost)
	if err != nil || host == "" {
		return "", 0, errors.New("invalid connect-udp target host")
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if host == "" {
		return "", 0, errors.New("empty connect-udp target host")
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, errors.New("invalid connect-udp target port")
	}
	return host, port, nil
}

func resolveConnectUDPOutbound(host string) (string, *config.Outbound) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil && ip4[0] == dns.VirtualAddrPrefix {
			index := int(binary.BigEndian.Uint16(ip4[2:4]))
			if name, ob, valid := config.GetDNSLie(index); valid {
				return name, ob
			}
			return "", nil
		}
		if config.DefaultProfile != nil {
			return host, config.DefaultProfile.GetOutboundByIP(ip)
		}
		return host, config.DefaultOutbound
	}
	if config.DefaultProfile != nil {
		ob, _ := config.DefaultProfile.GetOutbound(host)
		return host, ob
	}
	return host, config.DefaultOutbound
}

func connectUDPAllowed(ob *config.Outbound) bool {
	if ob == nil {
		return false
	}
	return ob.Hints.UDP&config.UDPHintAllow != 0 ||
		ob.Protocol == config.ProtocolConnectIP ||
		ob.SupportsConnectUDP()
}

func writeHTTPError(w io.Writer, status int, text string) {
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, text)
}

func serveConnectUDP(client net.Conn, initial []byte) {
	br := bufio.NewReader(io.MultiReader(bytes.NewReader(initial), client))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = req.Body.Close()

	if !proxy.HeaderContainsToken(req.Header.Values("Connection"), "upgrade") ||
		!proxy.HeaderContainsToken(req.Header.Values("Upgrade"), "connect-udp") {
		return
	}

	capsuleOK, err := proxy.ParseCapsuleProtocolHeader(req.Header.Values("Capsule-Protocol"))
	if err != nil || !capsuleOK {
		writeHTTPError(client, http.StatusBadRequest, "Bad Request")
		return
	}

	rawPath := req.URL.RawPath
	if rawPath == "" {
		rawPath = req.URL.Path
	}
	host, port, err := parseConnectUDPTargetPath(rawPath)
	if err != nil {
		writeHTTPError(client, http.StatusBadRequest, "Bad Request")
		return
	}

	dialHost, outbound := resolveConnectUDPOutbound(host)
	if dialHost == "" || !connectUDPAllowed(outbound) {
		writeHTTPError(client, http.StatusForbidden, "Forbidden")
		return
	}

	upstream, err := dialConnectUDPUpstream(outbound, dialHost, port)
	if err != nil {
		slog.Error("HTTP CONNECT-UDP dial failed", "client", client.RemoteAddr(), "host", dialHost, "port", port, "err", err)
		writeHTTPError(client, http.StatusBadGateway, "Bad Gateway")
		return
	}
	defer upstream.Close()

	if _, err := io.WriteString(client,
		"HTTP/1.1 101 Switching Protocols\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: connect-udp\r\n"+
			"Capsule-Protocol: ?1\r\n\r\n",
	); err != nil {
		return
	}

	slog.Info("HTTP CONNECT-UDP", "client", client.RemoteAddr(), "host", dialHost, "port", port, "outbound", outbound)

	capsuleConn := proxy.NewCapsuleConnectUDPConn(client, br, client.RemoteAddr())
	session := proxy.NewUDPSession(upstream, outbound)
	if err := session.WriteZeroPadding(); err != nil {
		slog.Error("HTTP CONNECT-UDP zero padding failed", "err", err)
		return
	}

	done := make(chan struct{}, 2)

	// Client DATAGRAM capsules -> upstream UDP.
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, quic.UDPPacketSize+1500)
		for {
			n, err := capsuleConn.Read(buf)
			if err != nil {
				return
			}
			if err := session.WriteUpstream(buf[:n]); err != nil {
				return
			}
		}
	}()

	// Upstream UDP -> client DATAGRAM capsules.
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, quic.UDPPacketSize+1500)
		for {
			n, err := upstream.Read(buf)
			if err != nil {
				return
			}
			reply := session.RewriteServer(buf[:n])
			if _, err := capsuleConn.Write(reply); err != nil {
				return
			}
		}
	}()

	<-done
	_ = upstream.Close()
	_ = client.Close()
	<-done
}
