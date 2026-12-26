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
	"slices"
	"strings"
	"time"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/proxy"
)

const (
	httpInitialReadTimeout = 15 * time.Second
	maxInlineHTTPBody      = 64 * 1024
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

func (c *aheadConn) WriteTo(w io.Writer) (int64, error) {
	var written int64
	if c.off < len(c.ahead) {
		n, err := w.Write(c.ahead[c.off:])
		written += int64(n)
		c.off += n
		if err != nil {
			return written, err
		}
	}
	n, err := io.Copy(w, c.Conn)
	return written + n, err
}

func (c *aheadConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.Conn, r)
}

func formatHTTPProxyRequest(conn net.Conn, br *bufio.Reader, req *http.Request) (header []byte, client net.Conn, err error) {
	if req.URL == nil || !req.URL.IsAbs() || req.URL.Scheme != "http" {
		_ = req.Body.Close()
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
	if !strings.EqualFold(req.Header.Get("Connection"), "upgrade") ||
		!strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		req.Header.Del("Connection")
	}

	// Only inline small fixed-length bodies (<= 64 KiB) so large uploads or chunked streams
	// are forwarded without buffering the entire payload in memory.
	var buf bytes.Buffer
	if req.ContentLength >= 0 && req.ContentLength <= maxInlineHTTPBody && len(req.TransferEncoding) == 0 {
		req.Header.Del("Transfer-Encoding")
		req.Header.Del("Trailer")
		if req.ContentLength > 0 {
			body, rerr := io.ReadAll(req.Body)
			_ = req.Body.Close()
			if rerr != nil {
				return nil, nil, rerr
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
		} else {
			_ = req.Body.Close()
			req.Body = http.NoBody
		}
		if err = req.Write(&buf); err != nil {
			return nil, nil, err
		}
	} else {
		// Stream body directly from br/conn after writing only the rewritten request headers.
		reqURI := req.URL.RequestURI()
		if reqURI == "" {
			reqURI = "/"
		}
		fmt.Fprintf(&buf, "%s %s HTTP/%d.%d\r\n", req.Method, reqURI, req.ProtoMajor, req.ProtoMinor)
		fmt.Fprintf(&buf, "Host: %s\r\n", req.Host)
		if req.ContentLength > 0 && req.Header.Get("Content-Length") == "" {
			fmt.Fprintf(&buf, "Content-Length: %d\r\n", req.ContentLength)
		}
		if len(req.TransferEncoding) > 0 && req.Header.Get("Transfer-Encoding") == "" {
			fmt.Fprintf(&buf, "Transfer-Encoding: %s\r\n", strings.Join(req.TransferEncoding, ", "))
		}
		if len(req.Trailer) > 0 && req.Header.Get("Trailer") == "" {
			keys := make([]string, 0, len(req.Trailer))
			for k := range req.Trailer {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			fmt.Fprintf(&buf, "Trailer: %s\r\n", strings.Join(keys, ", "))
		}
		if err = req.Header.Write(&buf); err != nil {
			return nil, nil, err
		}
		buf.WriteString("\r\n")
	}

	leftover := readLeftover(br)
	if len(leftover) == 0 {
		return buf.Bytes(), conn, nil
	}
	return buf.Bytes(), &aheadConn{Conn: conn, ahead: leftover}, nil
}

func parseHTTPProxy(conn net.Conn, initial []byte) (header []byte, client net.Conn, err error) {
	br := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(initial), conn), max(4096, len(initial)))
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, nil, err
	}
	return formatHTTPProxyRequest(conn, br, req)
}

func readLeftover(br *bufio.Reader) []byte {
	if n := br.Buffered(); n > 0 {
		rest := make([]byte, n)
		br.Read(rest)
		return rest
	}
	return nil
}

func wrapAheadConn(conn net.Conn, br *bufio.Reader) net.Conn {
	if leftover := readLeftover(br); len(leftover) > 0 {
		return &aheadConn{Conn: conn, ahead: leftover}
	}
	return conn
}

// Serve handles an inbound HTTP/CONNECT proxy connection.
func Serve(client net.Conn) {
	defer client.Close()

	_ = client.SetReadDeadline(time.Now().Add(httpInitialReadTimeout))
	br := bufio.NewReaderSize(client, 8192)
	req, err := http.ReadRequest(br)
	if err != nil {
		slog.Error("HTTP proxy read failed", "client", client.RemoteAddr(), "err", err)
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	if req.Method == http.MethodConnect {
		_ = req.Body.Close()
		host, port := netutil.SplitHostPort(req.Host)
		if host == "" || port < 0 || port > 65535 {
			return
		}
		if port == 0 {
			port = 443
		}
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		proxy.TCPRedirect(wrapAheadConn(client, br), &net.TCPAddr{Port: port}, host, nil)
		return
	}

	if req.Method == http.MethodGet && strings.HasPrefix(req.RequestURI, "/") {
		serveConnectUDPRequest(client, br, req)
		return
	}

	host, port := netutil.SplitHostPort(req.URL.Host)
	if host == "" {
		host, port = netutil.SplitHostPort(req.Host)
	}
	if port == 0 {
		port = 80
	}

	header, proxyConn, err := formatHTTPProxyRequest(client, br, req)
	if err != nil {
		return
	}
	proxy.TCPRedirect(proxyConn, &net.TCPAddr{Port: port}, host, header)
}
