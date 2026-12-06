package proxy

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/tlsutil"
)

const (
	tlsRecordHandshake byte = 0x16
	tlsRecordAlert     byte = 0x15
)

// GetHeader reads the initial payload from conn, reassembling a full TLS ClientHello record if present.
func GetHeader(conn net.Conn) ([]byte, error) {
	buf := make([]byte, 1460)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return nil, err
	}

	if buf[0] == tlsRecordHandshake {
		recvLen := n
		headerLen := tlsutil.GetHelloLength(buf[:n]) + 5
		if headerLen > recvLen {
			header := make([]byte, headerLen)
			copy(header, buf[:recvLen])
			for headerLen > recvLen {
				if n, err = conn.Read(header[recvLen:]); err != nil || n == 0 {
					return header[:recvLen], err
				}
				recvLen += n
			}
			return header, nil
		}
	}

	return buf[:n], err
}

// TCPRedirect routes an accepted client connection through config.DefaultProfile and relays traffic.
func TCPRedirect(client net.Conn, addr *net.TCPAddr, domain string, header []byte) {
	defer client.Close()

	startTime := time.Now()
	domain, outbound, ok := resolveRedirectTarget(addr, domain)
	if !ok {
		return
	}

	var conn net.Conn
	if outbound != nil && (outbound.Protocol != 0 || !outbound.Hints.IsZero()) {
		if outbound.Hints.TCP&config.TCPHintNoTCP != 0 {
			time.Sleep(time.Second)
			return
		}
		if header == nil {
			var err error
			header, err = GetHeader(client)
			if err != nil {
				slog.Error("read client header failed", "domain", domain, "err", err)
				return
			}
		}

		if len(header) > 0 && header[0] == tlsRecordHandshake {
			conn = redirectTLS(client, addr, outbound, domain, header, startTime)
		} else {
			var handled bool
			conn, handled = redirectHTTP(client, outbound, domain, addr.Port, header, startTime)
			if handled {
				return
			}
		}
	} else {
		conn = redirectDirect(client, addr, domain, header)
	}

	if conn == nil {
		return
	}
	defer conn.Close()

	if err := netutil.Relay(client, conn); err != nil {
		if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
			return // ignore i/o timeout
		}
		slog.Error("relay error", "err", err)
	}
}

func resolveRedirectTarget(addr *net.TCPAddr, domain string) (string, *config.Outbound, bool) {
	var outbound *config.Outbound

	if domain == "" {
		if index, ok := dns.ParseFakeIPIndex(addr.IP); ok {
			name, ob, valid := config.GetDNSLie(index)
			if !valid {
				slog.Warn("fake IP index out of range", "index", index, "ip", addr.IP)
				return "", nil, false
			}
			domain, outbound = name, ob
			addr.IP = nil
		}
	}

	if outbound == nil {
		if domain == "" {
			outbound = config.DefaultProfile.GetOutboundByIP(addr.IP)
			if outbound != nil {
				domain = addr.IP.String()
			}
		} else {
			outbound, _ = config.DefaultProfile.GetOutbound(domain)
		}
	}

	return domain, outbound, true
}

func redirectTLS(client net.Conn, addr *net.TCPAddr, outbound *config.Outbound, domain string, header []byte, startTime time.Time) net.Conn {
	offset, length, ech := tlsutil.GetSNI(header)
	if length > 0 {
		sni := string(header[offset : offset+length])
		if domain != sni {
			if ech {
				slog.Debug("tls hello with ECH", "domain", domain, "sni", sni)
			} else if addr.IP == nil {
				outbound, _ = config.DefaultProfile.GetOutbound(sni)
				if outbound == nil {
					return nil
				}
				domain = sni
			}
		}

		if outbound.Hints.TLS&config.TLSHintTLS13 != 0 {
			version := tlsutil.GetTLSVersion(header)
			if version < tls.VersionTLS13 {
				slog.Debug("rejected non-TLS 1.3 connection", "domain", domain, "version", tls.VersionName(version))
				return nil
			}
		}
	}

	if outbound.Hints.TLS&config.TLSHintRecordFrag != 0 {
		header, offset = tlsutil.FragmentClientHello(header, offset, length, tlsutil.FragmentOptions{
			SplitSNI:     outbound.Hints.TLS&config.TLSHintFrag != 0,
			SubHeader:    outbound.Hints.TLS&config.TLSHintSubFrag != 0,
			DiffVersions: outbound.Hints.TLS&config.TLSHintDiffVer != 0,
		})
	}

	port := addr.Port
	retry := 5
	for {
		slog.Info("Redirect", "client", client.RemoteAddr(), "domain", domain, "port", port, "device", outbound.Device, "elapsed", time.Since(startTime))

		conn, _, err := DialTCP(outbound, domain, port, header, offset, length)
		if err == nil {
			var serverHello [4096]byte
			var helloLen int
			if outbound.Timeout > 0 {
				err = conn.SetReadDeadline(time.Now().Add(time.Millisecond * time.Duration(outbound.Timeout)))
			}
			if err == nil {
				helloLen, err = conn.Read(serverHello[:])
			}

			if outbound.Hints.TCP&config.TCPHintOOB != 0 && retry > 0 {
				if err != nil {
					retry--
					conn.Close()
					continue
				}
				if helloLen > 5 && serverHello[0] == tlsRecordAlert {
					alertVer := binary.BigEndian.Uint16(serverHello[1:3])
					slog.Warn("TLS alert received, retrying", "domain", domain, "version", tls.VersionName(alertVer))
					retry--
					conn.Close()
					continue
				}
			}

			if err == nil {
				if _, err = client.Write(serverHello[:helloLen]); err != nil {
					conn.Close()
					slog.Error("write ServerHello failed", "domain", domain, "err", err)
					return nil
				}
				conn.SetReadDeadline(time.Time{})
				return conn
			}
			conn.Close()
		}

		if outbound.Fallback != nil {
			outbound = outbound.Fallback
			continue
		}
		slog.Error("redirect TLS failed", "domain", domain, "err", err)
		return nil
	}
}

func redirectHTTP(client net.Conn, outbound *config.Outbound, domain string, port int, header []byte, startTime time.Time) (net.Conn, bool) {
	slog.Info("Redirect", "client", client.RemoteAddr(), "domain", domain, "port", port, "device", outbound.Device, "elapsed", time.Since(startTime))

	switch {
	case outbound.Hints.HTTP&config.HTTPHintHTTP3 != 0:
		tlsutil.HTTPMove(client, "h3", header)
		return nil, true
	case outbound.Hints.HTTP&config.HTTPHintHTTPS != 0:
		tlsutil.HTTPMove(client, "https", header)
		return nil, true
	case outbound.Hints.HTTP&config.HTTPHintMove != 0:
		tlsutil.HTTPMove(client, outbound.Address, header)
		return nil, true
	case outbound.Hints.HTTP&config.HTTPHintStrip != 0:
		fronting := domain
		if outbound.Hints.HTTP&config.HTTPHintFronting != 0 {
			fronting = ""
		}
		conn, err := DialStrip(outbound, domain, fronting)
		if err != nil {
			slog.Error("dial strip failed", "err", err)
			return nil, true
		}
		if _, err = conn.Write(header); err != nil {
			conn.Close()
			slog.Error("write strip header failed", "err", err)
			return nil, true
		}
		return conn, false
	}

	offset, length := tlsutil.GetHost(header)
	conn, info, err := DialTCP(outbound, domain, port, header, offset, length)
	if err != nil && outbound.Fallback != nil {
		outbound = outbound.Fallback
		slog.Info("Redirect", "client", client.RemoteAddr(), "domain", domain, "port", port, "device", outbound.Device, "elapsed", time.Since(startTime))
		conn, info, err = DialTCP(outbound, domain, port, header, offset, length)
	}
	if err != nil {
		slog.Error("redirect HTTP failed", "domain", domain, "err", err)
		return nil, true
	}

	if info != nil {
		defer conn.Close()
		keep(outbound, client, conn, info)
		return nil, true
	}
	if length > 0 && outbound.Hints.TCP&(config.TCPHintFrag|config.TCPHintOOB|config.TCPHintTTL) != 0 {
		defer conn.Close()
		keepUserspace(outbound, client, conn)
		return nil, true
	}
	return conn, false
}

func redirectDirect(client net.Conn, addr *net.TCPAddr, domain string, header []byte) net.Conn {
	var (
		conn net.Conn
		err  error
	)
	if addr.IP != nil {
		slog.Info("Redirect", "client", client.RemoteAddr(), "target", addr)
		conn, err = net.DialTCP("tcp", nil, addr)
	} else {
		slog.Info("Redirect", "client", client.RemoteAddr(), "domain", domain, "port", addr.Port)
		conn, err = net.Dial("tcp", net.JoinHostPort(domain, strconv.Itoa(addr.Port)))
	}
	if err != nil {
		slog.Error("dial TCP failed", "domain", domain, "err", err)
		return nil
	}
	if header != nil {
		conn.Write(header)
	}
	return conn
}
