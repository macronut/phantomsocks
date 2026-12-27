package httpproxy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/proxy"
)

const (
	httpInitialReadTimeout = 15 * time.Second
	maxInlineHTTPBody      = 64 * 1024
)

var httpReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, 8192)
	},
}

func getHTTPReader(r io.Reader) *bufio.Reader {
	br := httpReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func putHTTPReader(br *bufio.Reader) {
	br.Reset(nil)
	httpReaderPool.Put(br)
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
			keys := slices.Sorted(maps.Keys(req.Trailer))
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
	return buf.Bytes(), netutil.NewPrefixConn(conn, leftover), nil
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
		return netutil.NewPrefixConn(conn, leftover)
	}
	return conn
}

// Serve handles an inbound HTTP/CONNECT proxy connection.
func Serve(client net.Conn) {
	defer client.Close()

	_ = client.SetReadDeadline(time.Now().Add(httpInitialReadTimeout))
	br := getHTTPReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		putHTTPReader(br)
		slog.Error("HTTP proxy read failed", "client", client.RemoteAddr(), "err", err)
		return
	}

	if req.Method == http.MethodConnect {
		_ = client.SetReadDeadline(time.Time{})
		_ = req.Body.Close()
		host, port := netutil.SplitHostPort(req.Host)
		if host == "" || port < 0 || port > 65535 {
			putHTTPReader(br)
			return
		}
		if port == 0 {
			port = 443
		}
		_ = client.SetWriteDeadline(time.Now().Add(httpInitialReadTimeout))
		_, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		_ = client.SetWriteDeadline(time.Time{})
		if err != nil {
			putHTTPReader(br)
			return
		}
		wrapped := wrapAheadConn(client, br)
		putHTTPReader(br)
		proxy.TCPRedirect(wrapped, &net.TCPAddr{Port: port}, host, nil)
		return
	}

	if req.Method == http.MethodGet && strings.HasPrefix(req.RequestURI, "/") {
		_ = client.SetReadDeadline(time.Time{})
		// Do not return br to the pool: serveConnectUDPRequest retains it for the session lifetime.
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

	// Keep the initial read deadline active while formatHTTPProxyRequest reads inline bodies.
	header, proxyConn, err := formatHTTPProxyRequest(client, br, req)
	putHTTPReader(br)
	if err != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})
	proxy.TCPRedirect(proxyConn, &net.TCPAddr{Port: port}, host, header)
}
