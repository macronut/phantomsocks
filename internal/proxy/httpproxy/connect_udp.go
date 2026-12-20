package httpproxy

import (
	"bufio"
	"bytes"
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
		if index, ok := dns.ParseFakeIPIndex(ip); ok {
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
		ob.Protocol == config.ProtocolConnectIP || ob.Protocol == config.ProtocolWireGuard ||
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

	upstream, status := OpenConnectUDP(req.URL.EscapedPath())
	if status != 0 {
		writeHTTPError(client, status, http.StatusText(status))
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

	capsuleConn := proxy.NewCapsuleConnectUDPConn(client, br, client.RemoteAddr())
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
			if _, err := upstream.Write(buf[:n]); err != nil {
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
			reply := buf[:n]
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

// OpenConnectUDP shares target parsing, routing and UDP policy across HTTP versions.
func OpenConnectUDP(path string) (net.Conn, int) {
	host, port, err := parseConnectUDPTargetPath(path)
	if err != nil {
		return nil, http.StatusBadRequest
	}
	target, ob := resolveConnectUDPOutbound(host)
	if target == "" || !connectUDPAllowed(ob) {
		return nil, http.StatusForbidden
	}
	c, err := dialConnectUDPUpstream(ob, target, port)
	if err != nil {
		slog.Error("CONNECT-UDP dial failed", "host", host, "port", port, "err", err)
		return nil, http.StatusBadGateway
	}
	session := proxy.NewUDPSession(c, ob)
	if err = session.WriteZeroPadding(); err != nil {
		c.Close()
		return nil, http.StatusBadGateway
	}
	slog.Info("HTTP CONNECT-UDP", "host", target, "port", port, "outbound", ob)
	return &udpUpstream{Conn: c, session: session}, 0
}

type udpUpstream struct {
	net.Conn
	session proxy.UDPSession
}

func (c *udpUpstream) Write(p []byte) (int, error) {
	if err := c.session.WriteUpstream(p); err != nil {
		return 0, err
	}
	return len(p), nil
}
func (c *udpUpstream) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n == 0 {
		return 0, err
	}
	return copy(p, c.session.RewriteServer(p[:n])), err
}
