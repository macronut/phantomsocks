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

func extractHostHeader(headers string) (string, bool) {
	for line := range strings.SplitSeq(headers, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			return "", false
		}
		if len(line) >= 5 && strings.EqualFold(line[:5], "host:") {
			return strings.TrimSpace(line[5:]), true
		}
	}
	return "", false
}

func hasCRLFOrCtrl(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// HTTPMove writes a synthetic HTTP 200 or 302 redirect response to conn.
func HTTPMove(conn net.Conn, host string, b []byte) bool {
	var buf bytes.Buffer
	reqLine, rest, hasLine := strings.Cut(string(b), "\r\n")
	var targetPath string
	if hasLine {
		parts := strings.Fields(reqLine)
		if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/") || hasCRLFOrCtrl(parts[1]) {
			return false
		}
		targetPath = parts[1]
	}

	switch host {
	case "":
		slog.Debug("HTTPMove request", "bytes", len(b))
		buf.WriteString("HTTP/1.1 200 OK")
	case "https", "h3":
		if !hasLine {
			return false
		}
		hostVal, ok := extractHostHeader(rest)
		if !ok || hostVal == "" || hasCRLFOrCtrl(hostVal) || strings.ContainsRune(hostVal, ' ') {
			return false
		}
		buf.WriteString("HTTP/1.1 302 Found\r\nLocation: https://")
		buf.WriteString(hostVal)
		buf.WriteString(targetPath)
	default:
		if !hasLine || hasCRLFOrCtrl(host) {
			return false
		}
		buf.WriteString("HTTP/1.1 302 Found\r\nLocation: ")
		buf.WriteString(host)
		buf.WriteString(targetPath)
	}

	buf.WriteString("\r\nCache-Control: private")
	if host == "h3" {
		buf.WriteString("\r\nAlt-Svc: h3=\":443\"; ma=2592000,h3-29=\":443\"; ma=2592000; persist=1")
	}
	buf.WriteString("\r\nContent-Length: 0\r\n\r\n")

	_, err := conn.Write(buf.Bytes())
	return err == nil
}
