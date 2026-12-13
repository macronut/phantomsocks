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
	"strings"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/proxy"
)

type aheadConn struct {
	net.Conn
	ahead []byte
	off   int
}

func (c *aheadConn) Read(b []byte) (int, error) {
	if c.off < len(c.ahead) {
		n := copy(b, c.ahead[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(b)
}

func parseHTTPProxy(conn net.Conn, initial []byte) (header []byte, client net.Conn, err error) {
	br := bufio.NewReader(io.MultiReader(bytes.NewReader(initial), conn))
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, nil, err
	}

	body, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(body))

	if req.URL == nil || !req.URL.IsAbs() || req.URL.Scheme != "http" {
		return nil, nil, errors.New("bad request")
	}

	if req.Host == "" {
		req.Host = req.URL.Host
	}
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Authenticate")
	req.Header.Del("Keep-Alive")
	req.Header.Del("TE")
	req.Header.Del("Trailer")
	req.Header.Del("Transfer-Encoding")
	if !strings.EqualFold(req.Header.Get("Connection"), "upgrade") ||
		!strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		req.Header.Del("Connection")
	}

	var buf bytes.Buffer
	if err = req.Write(&buf); err != nil {
		return nil, nil, err
	}

	leftover := readLeftover(br)
	return buf.Bytes(), &aheadConn{Conn: conn, ahead: leftover}, nil
}

func readLeftover(br *bufio.Reader) []byte {
	if n := br.Buffered(); n > 0 {
		rest := make([]byte, n)
		br.Read(rest)
		return rest
	}
	return nil
}

// Serve handles an inbound HTTP/CONNECT proxy connection.
func Serve(client net.Conn) {
	defer client.Close()

	var b [1500]byte
	n, err := client.Read(b[:])
	if err != nil {
		slog.Error("HTTP proxy read failed", "client", client.RemoteAddr(), "err", err)
		return
	}

	end := bytes.IndexByte(b[:n], '\n')
	if end < 0 {
		return
	}

	var method, target string
	fmt.Sscanf(string(b[:end]), "%s%s", &method, &target)

	if method == "CONNECT" {
		host, port := netutil.SplitHostPort(target)
		if host == "" {
			return
		}
		if port == 0 {
			port = 80
		}
		fmt.Fprint(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		proxy.TCPRedirect(client, &net.TCPAddr{Port: port}, host, nil)
		return
	}

	if method == "GET" && strings.HasPrefix(target, "/") {
		serveConnectUDP(client, b[:n])
		return
	}

	authority := strings.TrimPrefix(target, "http://")
	if i := strings.IndexByte(authority, '/'); i >= 0 {
		authority = authority[:i]
	}
	host, port := netutil.SplitHostPort(authority)
	if port == 0 {
		port = 80
	}

	header, proxyConn, err := parseHTTPProxy(client, b[:n])
	if err != nil {
		return
	}
	proxy.TCPRedirect(proxyConn, &net.TCPAddr{Port: port}, host, header)
}
