package tlsutil

import (
	"bytes"
	"log/slog"
	"net"
	"strings"
)

// GetHost locates the HTTP Host header value byte range within the HTTP header block of b.
func GetHost(b []byte) (offset, length int) {
	headerEnd := len(b)
	if end := bytes.Index(b, []byte("\r\n\r\n")); end != -1 {
		headerEnd = end + 2
	} else if end := bytes.Index(b, []byte("\n\n")); end != -1 {
		headerEnd = end + 1
	}

	for lineStart := 0; lineStart < headerEnd; {
		relEnd := bytes.IndexByte(b[lineStart:headerEnd], '\n')
		if relEnd == -1 {
			return 0, 0
		}
		lineEnd := lineStart + relEnd
		nextStart := lineEnd + 1
		if lineEnd > lineStart && b[lineEnd-1] == '\r' {
			lineEnd--
		}

		line := b[lineStart:lineEnd]
		if len(line) >= 5 && strings.EqualFold(string(line[:5]), "Host:") {
			valStart := lineStart + 5
			for valStart < lineEnd && (b[valStart] == ' ' || b[valStart] == '\t') {
				valStart++
			}
			valEnd := lineEnd
			for valEnd > valStart && (b[valEnd-1] == ' ' || b[valEnd-1] == '\t') {
				valEnd--
			}
			if valEnd > valStart {
				return valStart, valEnd - valStart
			}
			return 0, 0
		}

		lineStart = nextStart
	}
	return 0, 0
}

// GetRequestHost locates the HTTP Host header value byte range when b begins with an HTTP request line.
func GetRequestHost(b []byte) (offset, length int) {
	firstNL := bytes.IndexByte(b, '\n')
	if firstNL <= 0 {
		return 0, 0
	}
	firstLine := b[:firstNL]
	if firstLine[len(firstLine)-1] == '\r' {
		firstLine = firstLine[:len(firstLine)-1]
	}
	if !bytes.Contains(firstLine, []byte(" HTTP/")) {
		return 0, 0
	}
	return GetHost(b)
}

// HTTPMove writes a synthetic HTTP 200 or 302 redirect response to conn.
func HTTPMove(conn net.Conn, host string, b []byte) bool {
	data := make([]byte, 1460)
	n := 0
	switch host {
	case "":
		slog.Debug("HTTPMove request", "bytes", len(b))
		n += copy(data[n:], "HTTP/1.1 200 OK")
	case "https", "h3":
		n += copy(data[n:], "HTTP/1.1 302 Found\r\nLocation: https://")

		header := string(b)
		start := strings.Index(header, "Host: ")
		if start < 0 {
			return false
		}
		start += 6
		end := strings.Index(header[start:], "\r\n")
		if end < 0 {
			return false
		}
		end += start
		n += copy(data[n:], header[start:end])

		start = 4
		end = strings.Index(header[start:], " ")
		if end < 0 {
			return false
		}
		end += start
		n += copy(data[n:], header[start:end])
	default:
		n += copy(data[n:], "HTTP/1.1 302 Found\r\nLocation: ")
		n += copy(data[n:], host)

		start := 4
		if start >= len(b) {
			return false
		}
		header := string(b)
		end := strings.Index(header[start:], " ")
		if end < 0 {
			return false
		}
		end += start
		n += copy(data[n:], header[start:end])
	}

	n += copy(data[n:], "\r\nCache-Control: private")
	if host == "h3" {
		n += copy(data[n:], "\r\nAlt-Svc: h3=\":443\"; ma=2592000,h3-29=\":443\"; ma=2592000; persist=1")
	}
	n += copy(data[n:], "\r\nContent-Length: 0\r\n\r\n")

	conn.Write(data[:n])
	return true
}
