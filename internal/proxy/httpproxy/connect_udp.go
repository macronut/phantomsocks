package httpproxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/netutil"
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
	host = netutil.CleanHost(host)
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
			if name, outbound, valid := config.GetDNSLie(index); valid {
				return name, outbound
			}
			return "", nil
		}
		if config.DefaultProfile != nil {
			return host, config.DefaultProfile.GetOutboundByIP(ip)
		}
		return host, config.GetDefaultOutbound()
	}
	if config.DefaultProfile != nil {
		outbound, _ := config.DefaultProfile.GetOutbound(host)
		return host, outbound
	}
	return host, config.GetDefaultOutbound()
}

func connectUDPAllowed(outbound *config.Outbound) bool {
	if outbound == nil {
		return false
	}
	return outbound.Hints.UDP&config.UDPHintAllow != 0 ||
		outbound.Protocol == config.ProtocolConnectIP || outbound.Protocol == config.ProtocolWireGuard ||
		outbound.SupportsConnectUDP()
}

func writeHTTPError(conn net.Conn, status int, text string) {
	_ = conn.SetWriteDeadline(time.Now().Add(httpInitialReadTimeout))
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, text)
	_ = conn.SetWriteDeadline(time.Time{})
}

func serveConnectUDPRequest(client net.Conn, br *bufio.Reader, req *http.Request) {
	_ = req.Body.Close()

	if !proxy.HeaderContainsToken(req.Header.Values("Connection"), "upgrade") ||
		!proxy.HeaderContainsToken(req.Header.Values("Upgrade"), "connect-udp") {
		return
	}

	capsuleOK, err := quic.ParseCapsuleProtocolHeader(req.Header.Values("Capsule-Protocol"))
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

	_ = client.SetWriteDeadline(time.Now().Add(httpInitialReadTimeout))
	if _, err := io.WriteString(client,
		"HTTP/1.1 101 Switching Protocols\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: connect-udp\r\n"+
			"Capsule-Protocol: ?1\r\n\r\n",
	); err != nil {
		return
	}
	_ = client.SetWriteDeadline(time.Time{})

	capsuleConn := proxy.NewCapsuleConnectUDPConn(client, br, client.RemoteAddr())
	const connectUDPIdleTimeout = 2 * time.Minute
	clientDL := netutil.NewDeadlineThrottler(connectUDPIdleTimeout)
	upstreamDL := netutil.NewDeadlineThrottler(connectUDPIdleTimeout)
	_ = clientDL.ForceRead(client)
	_ = upstreamDL.ForceRead(upstream)

	done := make(chan struct{}, 1)

	// Upstream UDP -> client DATAGRAM capsules.
	go func() {
		defer func() {
			_ = client.Close()
			done <- struct{}{}
		}()
		bufPtr := netutil.GetUDPBuf()
		defer netutil.PutUDPBuf(bufPtr)
		buf := *bufPtr
		for {
			n, err := upstream.Read(buf)
			if err != nil {
				return
			}
			_ = upstreamDL.RefreshRead(upstream)
			_ = clientDL.RefreshRead(client)
			if _, err := capsuleConn.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	// Client DATAGRAM capsules -> upstream UDP (on caller goroutine).
	bufPtr := netutil.GetUDPBuf()
	buf := *bufPtr
	for {
		n, err := capsuleConn.Read(buf)
		if err != nil {
			break
		}
		_ = clientDL.RefreshRead(client)
		_ = upstreamDL.RefreshRead(upstream)
		if _, err := upstream.Write(buf[:n]); err != nil {
			break
		}
	}
	netutil.PutUDPBuf(bufPtr)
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
	target, outbound := resolveConnectUDPOutbound(host)
	if target == "" || !connectUDPAllowed(outbound) {
		return nil, http.StatusForbidden
	}
	c, err := dialConnectUDPUpstream(outbound, target, port)
	if err != nil {
		slog.Error("CONNECT-UDP dial failed", "host", host, "port", port, "err", err)
		return nil, http.StatusBadGateway
	}
	session := proxy.NewUDPSession(c, outbound)
	if err = session.WriteZeroPadding(); err != nil {
		c.Close()
		return nil, http.StatusBadGateway
	}
	slog.Info("HTTP CONNECT-UDP", "host", target, "port", port, "outbound", outbound)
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
