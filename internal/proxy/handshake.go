package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/resolver"
	"github.com/macronut/phantomsocks/internal/socks5"
)

var proxyTLSSessionCache = tls.NewLRUClientSessionCache(256)

func stripTLSConfig(outbound *config.Outbound, host, fronting string) *tls.Config {
	insecure := outbound != nil && outbound.Hints.TLS&config.TLSHintInsecure != 0
	if fronting == "" && !insecure {
		// Domain fronting omits SNI while still verifying the peer certificate
		// chain and hostname against the real target host.
		var conf *tls.Config
		conf = &tls.Config{
			InsecureSkipVerify: true,
			ClientSessionCache: proxyTLSSessionCache,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("tls: server sent no certificates")
				}
				opts := x509.VerifyOptions{
					DNSName:       host,
					Roots:         conf.RootCAs,
					Intermediates: x509.NewCertPool(),
				}
				for _, cert := range cs.PeerCertificates[1:] {
					opts.Intermediates.AddCert(cert)
				}
				_, err := cs.PeerCertificates[0].Verify(opts)
				return err
			},
		}
		return conf
	}
	return &tls.Config{
		ServerName:         fronting,
		InsecureSkipVerify: insecure,
		ClientSessionCache: proxyTLSSessionCache,
	}
}

func httpsProxyTLSConfig(outbound *config.Outbound) *tls.Config {
	serverName := outbound.Address
	if strings.Contains(serverName, "://") {
		sanitized := strings.ReplaceAll(strings.ReplaceAll(serverName, "{target_host}", "target-host"), "{target_port}", "443")
		if u, err := url.Parse(sanitized); err == nil && u.Hostname() != "" {
			serverName = u.Hostname()
		}
	} else if host, _, err := net.SplitHostPort(serverName); err == nil {
		serverName = host
	}
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: outbound.Hints.TLS&config.TLSHintInsecure != 0,
		ClientSessionCache: proxyTLSSessionCache,
	}
}

// DialStrip opens a TLS connection to host:443 using optional fronting as SNI.
func DialStrip(outbound *config.Outbound, host, fronting string) (*tls.Conn, error) {
	conf := stripTLSConfig(outbound, host, fronting)

	if outbound.IsHTTP3Proxy() || outbound.IsHTTP2Proxy() {
		var (
			rawConn net.Conn
			err     error
		)
		if outbound.IsHTTP3Proxy() {
			rawConn, _, err = dialHTTP3ProxyTCP(outbound, host, 443, nil)
		} else {
			rawConn, _, err = dialHTTP2ProxyTCP(outbound, host, 443, nil)
		}
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(rawConn, conf)
		if err := tlsConn.Handshake(); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}

	addr, err := resolver.ResolveTCPAddr(outbound, host, 443)
	if err != nil {
		return nil, err
	}

	if outbound.UsesTunnel() {
		ep := outbound.TunnelEndpoint()
		if ep == nil {
			return nil, errors.New("tunnel outbound not initialized")
		}
		ap := netutil.TCPAddrPort(addr)
		if !ap.IsValid() || !outbound.TunnelAcceptsAddr(ap.Addr()) {
			if outbound.UsesDualStackTunnel() {
				return nil, errors.New("tunnel has no matching destination address")
			}
			return nil, errors.New("tunnel requires an IPv6 destination")
		}
		ctx := context.Background()
		var cancel context.CancelFunc
		if outbound.Timeout > 0 {
			ctx, cancel = context.WithTimeout(ctx, time.Millisecond*time.Duration(outbound.Timeout))
			defer cancel()
		}
		rawConn, err := ep.DialTCP(ctx, ap)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(rawConn, conf)
		if err := tlsConn.Handshake(); err != nil {
			rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}

	timeout := 10 * time.Second
	if outbound.Timeout > 0 && outbound.Timeout != 65535 {
		timeout = time.Millisecond * time.Duration(outbound.Timeout)
	}
	return tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr.String(), conf)
}

var errInvalidProxy = errors.New("invalid proxy")

func buildConnectRequest(outbound *config.Outbound, host string, port int) []byte {
	header := fmt.Sprintf("CONNECT %s HTTP/1.1\r\n", net.JoinHostPort(host, strconv.Itoa(port)))
	if outbound.Authorization != "" {
		header += fmt.Sprintf("Proxy-Authorization: %s\r\n", outbound.Authorization)
	}
	header += "\r\n"
	return []byte(header)
}

// Handshake performs the upstream HTTP/HTTPS/SOCKS4/SOCKS5 handshake over conn.
func Handshake(outbound *config.Outbound, conn net.Conn, sender packet.PacketSender, host string, port int) (net.Conn, error) {
	tcpHint := outbound.Hints.TCP & config.TCPHintModify
	var (
		proxySeq uint32
		err      error
	)

	switch outbound.Protocol {
	case config.ProtocolDirect, config.ProtocolRedirect, config.ProtocolNAT64, config.Protocol6in4, config.Protocol6to4, config.ProtocolConnectIP, config.ProtocolWireGuard:
	case config.ProtocolHTTP:
		if outbound.IsHTTP2Proxy() || outbound.IsHTTP3Proxy() {
			// Multiplexed HTTP/2 and HTTP/3 CONNECT are handled directly by DialTCP.
		} else if outbound.IsHTTPSProxy() {
			conn, err = handshakeHTTPS(outbound, conn, sender, host, port, tcpHint)
		} else {
			proxySeq, err = handshakeHTTP(outbound, conn, sender, host, port, tcpHint)
		}
	case config.ProtocolSOCKS4:
		proxySeq, err = handshakeSOCKS4(outbound, conn, sender, host, port, tcpHint)
	case config.ProtocolSOCKS5:
		conn, proxySeq, err = handshakeSOCKS5(outbound, conn, sender, host, port, tcpHint)
	}
	if err != nil {
		return conn, err
	}

	if sender != nil {
		sender.AddTCPSeq(proxySeq)
	}
	return conn, nil
}

func handshakeHTTP(outbound *config.Outbound, conn net.Conn, sender packet.PacketSender, host string, port int, tcpHint uint32) (uint32, error) {
	request := buildConnectRequest(outbound, host, port)
	var proxySeq uint32

	if sender != nil && tcpHint&config.TCPHintFake != 0 {
		var n int
		var err error
		if tcpHint&config.TCPHintFrag != 0 {
			n, err = conn.Write(request[:4])
		} else if tcpHint&config.TCPHintReverse != 0 {
			n, err = conn.Write(request[:10])
		}
		if err != nil {
			return 0, err
		}
		proxySeq += uint32(n)

		fakePayload := make([]byte, len(request))
		if err = sender.SendModifiedPacket(fakePayload, tcpHint, outbound.TTL, 2); err != nil {
			return 0, err
		}

		switch {
		case tcpHint&config.TCPHintFrag != 0:
			n, err = conn.Write(request[4:])
		case tcpHint&config.TCPHintReverse != 0:
			n, err = conn.Write(request[10:])
		default:
			n, err = conn.Write(request)
		}
		if err != nil {
			return 0, err
		}
		proxySeq += uint32(n)
	} else {
		n, err := conn.Write(request)
		if err != nil || n == 0 {
			return 0, err
		}
		proxySeq += uint32(n)
	}

	var response [128]byte
	n, err := conn.Read(response[:])
	if err != nil || !bytes.HasPrefix(response[:n], []byte("HTTP/1.1 200 ")) {
		return 0, errors.New("failed to connect to proxy")
	}
	return proxySeq, nil
}

func handshakeHTTPS(outbound *config.Outbound, conn net.Conn, sender packet.PacketSender, host string, port int, tcpHint uint32) (net.Conn, error) {
	if sender != nil && tcpHint&config.TCPHintFake != 0 {
		var b [264]byte
		if err := sender.SendModifiedPacket(b[:], tcpHint, outbound.TTL, 2); err != nil {
			return conn, err
		}
	}

	conn = tls.Client(conn, httpsProxyTLSConfig(outbound))
	request := buildConnectRequest(outbound, host, port)
	n, err := conn.Write(request)
	if err != nil || n == 0 {
		return conn, err
	}

	var response [128]byte
	n, err = conn.Read(response[:])
	if err != nil || !bytes.HasPrefix(response[:n], []byte("HTTP/1.1 200 ")) {
		return conn, errors.New("failed to connect to proxy")
	}
	return conn, nil
}

func handshakeSOCKS4(outbound *config.Outbound, conn net.Conn, sender packet.PacketSender, host string, port int, tcpHint uint32) (uint32, error) {
	if sender != nil && tcpHint&config.TCPHintFake != 0 {
		var b [264]byte
		if err := sender.SendModifiedPacket(b[:], tcpHint, outbound.TTL, 2); err != nil {
			return 0, err
		}
	}

	req := make([]byte, 0, 10+len(host))
	req = append(req, 0x04, 0x01)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if ip := net.ParseIP(host).To4(); ip != nil {
		req = append(req, ip...)
		req = append(req, 0x00)
	} else {
		req = append(req, 0, 0, 0, 1, 0x00)
		req = append(req, host...)
		req = append(req, 0x00)
	}

	n, err := conn.Write(req)
	if err != nil {
		return 0, err
	}
	proxySeq := uint32(n)

	var reply [8]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil {
		return 0, err
	}
	if reply[0] != 0 || reply[1] != 90 {
		return 0, errInvalidProxy
	}
	return proxySeq, nil
}

func handshakeSOCKS5(outbound *config.Outbound, conn net.Conn, sender packet.PacketSender, host string, port int, tcpHint uint32) (net.Conn, uint32, error) {
	var b [264]byte
	if sender != nil && tcpHint&config.TCPHintFake != 0 {
		if err := sender.SendModifiedPacket(b[:], tcpHint, outbound.TTL, 2); err != nil {
			return conn, 0, err
		}
	}

	written, err := socks5.NegotiateAuth(conn, outbound.Authorization)
	if err != nil {
		return nil, 0, errInvalidProxy
	}
	proxySeq := uint32(written)

	var n int
	if outbound.DNS != nil {
		_, ips := resolver.NSLookup(outbound, host, 0)
		if len(ips) > 0 {
			ip := ips[rand.IntN(len(ips))]
			if ip4 := ip.To4(); ip4 != nil {
				copy(b[:], []byte{0x05, 0x01, 0x00, 0x01})
				copy(b[4:], ip4[:4])
				binary.BigEndian.PutUint16(b[8:], uint16(port))
				n, err = conn.Write(b[:10])
			} else {
				copy(b[:], []byte{0x05, 0x01, 0x00, 0x04})
				copy(b[4:], ip[:16])
				binary.BigEndian.PutUint16(b[20:], uint16(port))
				n, err = conn.Write(b[:22])
			}
			host = ""
		}
	}

	if host != "" {
		copy(b[:], []byte{0x05, 0x01, 0x00, 0x03})
		hostLen := len(host)
		b[4] = byte(hostLen)
		copy(b[5:], host)
		binary.BigEndian.PutUint16(b[5+hostLen:], uint16(port))
		n, err = conn.Write(b[:7+hostLen])
	}
	if err != nil {
		return conn, 0, err
	}
	proxySeq += uint32(n)

	n, err = conn.Read(b[:])
	if err != nil {
		return conn, 0, err
	}
	if n < 2 || b[0] != 0x05 || b[1] != 0x00 {
		return nil, 0, errInvalidProxy
	}
	return conn, proxySeq, nil
}

// DialUDP opens a direct or SOCKS5-relayed UDP connection to host:port.
func DialUDP(outbound *config.Outbound, host string, port int) (net.Conn, error) {
	return DialUDPWithDeadline(outbound, host, port, time.Time{})
}

func dialTunnelUDP(outbound *config.Outbound, raddrs []*net.TCPAddr) (net.Conn, error) {
	ep := outbound.TunnelEndpoint()
	if ep == nil {
		return nil, errors.New("tunnel outbound not initialized")
	}
	var lastErr error
	start := rand.IntN(len(raddrs))
	for i := range len(raddrs) {
		ap := netutil.TCPAddrPort(raddrs[(i+start)%len(raddrs)])
		if !ap.IsValid() || !outbound.TunnelAcceptsAddr(ap.Addr()) {
			continue
		}
		conn, err := ep.DialUDP(ap)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	if outbound.UsesDualStackTunnel() {
		return nil, errors.New("tunnel has no matching destination address")
	}
	return nil, errors.New("tunnel requires an IPv6 destination")
}

// DialUDPWithDeadline opens a direct, tunnel, HTTP CONNECT-UDP (RFC 9298), or SOCKS5-relayed UDP connection with an optional setup deadline.
func DialUDPWithDeadline(outbound *config.Outbound, host string, port int, deadline time.Time) (net.Conn, error) {
	if deadline.IsZero() {
		timeout := 10 * time.Second
		if outbound != nil && outbound.Timeout > 0 && outbound.Timeout != 65535 {
			timeout = time.Millisecond * time.Duration(outbound.Timeout)
		}
		deadline = time.Now().Add(timeout)
	}
	if outbound.Protocol == config.ProtocolHTTP {
		if !outbound.SupportsConnectUDP() {
			return nil, errors.New("HTTP CONNECT-UDP requires udp hint")
		}
		switch {
		case outbound.IsHTTP3Proxy():
			return dialHTTP3ProxyUDP(outbound, host, port, deadline)
		case outbound.IsHTTP2Proxy():
			return dialHTTP2ProxyUDP(outbound, host, port, deadline)
		default:
			return dialHTTP1ProxyUDP(outbound, host, port, deadline)
		}
	}

	if outbound.Protocol == config.ProtocolSOCKS5 && outbound.UsesProxyDevice() {
		if host == "" {
			return nil, errInvalidProxy
		}
		proxyHost, proxyPort, err := parseProxyHostPort(outbound)
		if err != nil {
			return nil, err
		}
		tcpConn, _, err := DialTCP(outbound.DeviceOutbound, proxyHost, proxyPort, nil, 0, 0)
		if err != nil {
			return nil, err
		}
		return completeSOCKS5UDPAssociate(outbound, tcpConn, nil, 0, nil, proxyHost, host, port, deadline)
	}

	raddrs, err := resolver.GetRemoteAddresses(outbound, host, port)
	if err != nil {
		return nil, err
	}
	raddr := raddrs[rand.IntN(len(raddrs))]

	errInvalidProxy := errors.New("invalid proxy")
	var tcpConn net.Conn

	switch outbound.Protocol {
	case config.ProtocolDirect, config.ProtocolRedirect, config.ProtocolNAT64:
		if outbound.UsesTunnel() {
			return dialTunnelUDP(outbound, raddrs)
		}
		var laddr *net.UDPAddr
		if dev := outbound.PhysicalDevice(); dev != "" {
			localTCP, err := netutil.GetLocalTCPAddr(dev, raddr.IP.To4() == nil)
			if err != nil {
				return nil, err
			}
			laddr = &net.UDPAddr{IP: localTCP.IP}
		}
		return net.DialUDP("udp", laddr, &net.UDPAddr{IP: raddr.IP, Port: raddr.Port})
	case config.Protocol6in4, config.Protocol6to4, config.ProtocolConnectIP, config.ProtocolWireGuard:
		return dialTunnelUDP(outbound, raddrs)
	case config.ProtocolSOCKS5:
		if host == "" {
			return nil, errInvalidProxy
		}

		var (
			sender packet.PacketSender
			laddr  *net.TCPAddr
		)
		tcpHint := outbound.Hints.TCP & config.TCPHintModify
		if outbound.UsesTunnel() {
			ep := outbound.TunnelEndpoint()
			if ep == nil {
				return nil, errors.New("tunnel outbound not initialized")
			}
			ctx := context.Background()
			var cancel context.CancelFunc
			if !deadline.IsZero() {
				ctx, cancel = context.WithDeadline(ctx, deadline)
			} else if outbound.Timeout > 0 {
				ctx, cancel = context.WithTimeout(ctx, time.Millisecond*time.Duration(outbound.Timeout))
			}
			var dialedRAddr *net.TCPAddr
			var lastErr error
			start := rand.IntN(len(raddrs))
			for i := range len(raddrs) {
				cand := raddrs[(i+start)%len(raddrs)]
				ap := netutil.TCPAddrPort(cand)
				if !ap.IsValid() || !outbound.TunnelAcceptsAddr(ap.Addr()) {
					continue
				}
				if tcpHint != 0 && !outbound.UsesDualStackTunnel() {
					tcpConn, sender, lastErr = ep.DialTCPWithSender(ctx, ap, outbound.DialConfig())
				} else {
					tcpConn, lastErr = ep.DialTCP(ctx, ap)
				}
				if lastErr == nil {
					dialedRAddr = cand
					break
				}
			}
			if cancel != nil {
				cancel()
			}
			if tcpConn == nil {
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, errors.New("tunnel has no matching SOCKS5 proxy address")
			}
			raddr = dialedRAddr
		} else {
			laddr, err = netutil.GetLocalTCPAddr(outbound.PhysicalDevice(), raddr.IP.To4() == nil)
			if err != nil {
				return nil, err
			}
			if tcpHint != 0 {
				var synPacket *packet.ConnectionInfo
				tcpConn, synPacket, err = packet.Current().DialConnInfo(laddr, raddr, outbound.DialConfig(), nil)
				if err != nil {
					return nil, err
				}
				if synPacket == nil {
					if tcpConn != nil {
						tcpConn.Close()
					}
					return nil, errors.New("connection does not exist")
				}
				synPacket.AddTCPSeq(1)
				sender = packet.NewBackendSender(packet.Current(), synPacket)
			} else {
				dialer := net.Dialer{Deadline: deadline}
				conn, err := dialer.DialTCP(context.Background(), "tcp", netutil.TCPAddrPort(laddr), netutil.TCPAddrPort(raddr))
				if err != nil {
					return nil, err
				}
				tcpConn = conn
			}
		}
		return completeSOCKS5UDPAssociate(outbound, tcpConn, sender, tcpHint, laddr, raddr.IP.String(), host, port, deadline)
	}

	return nil, errInvalidProxy
}

func completeSOCKS5UDPAssociate(
	outbound *config.Outbound,
	tcpConn net.Conn,
	sender packet.PacketSender,
	tcpHint uint32,
	laddr *net.TCPAddr,
	fallbackRelayHost string,
	host string,
	port int,
	deadline time.Time,
) (net.Conn, error) {
	if !deadline.IsZero() {
		if err := tcpConn.SetDeadline(deadline); err != nil {
			tcpConn.Close()
			return nil, err
		}
	}

	var b [264]byte
	if sender != nil && tcpHint&config.TCPHintFake != 0 {
		if err := sender.SendModifiedPacket(b[:], tcpHint, outbound.TTL, 2); err != nil {
			tcpConn.Close()
			return nil, err
		}
	}

	if _, err := socks5.NegotiateAuth(tcpConn, outbound.Authorization); err != nil {
		tcpConn.Close()
		return nil, errInvalidProxy
	}

	// the client may send from any address, so the request carries 0.0.0.0:0
	if _, err := tcpConn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		tcpConn.Close()
		return nil, err
	}
	if _, err := io.ReadFull(tcpConn, b[:4]); err != nil {
		tcpConn.Close()
		return nil, err
	}
	if b[0] != 0x05 || b[1] != 0x00 {
		tcpConn.Close()
		return nil, errInvalidProxy
	}

	var udpAddr net.UDPAddr
	switch b[3] {
	case 0x01:
		if _, err := io.ReadFull(tcpConn, b[4:10]); err != nil {
			tcpConn.Close()
			return nil, err
		}
		udpAddr.IP = net.IP(b[4:8])
		udpAddr.Port = int(binary.BigEndian.Uint16(b[8:10]))
	case 0x03:
		if _, err := io.ReadFull(tcpConn, b[4:5]); err != nil {
			tcpConn.Close()
			return nil, err
		}
		hostLen := int(b[4])
		if _, err := io.ReadFull(tcpConn, b[5:7+hostLen]); err != nil {
			tcpConn.Close()
			return nil, err
		}
		udpAddr.IP = net.ParseIP(string(b[5 : 5+hostLen]))
		udpAddr.Port = int(binary.BigEndian.Uint16(b[5+hostLen:]))
	case 0x04:
		if _, err := io.ReadFull(tcpConn, b[4:22]); err != nil {
			tcpConn.Close()
			return nil, err
		}
		udpAddr.IP = net.IP(b[4:20])
		udpAddr.Port = int(binary.BigEndian.Uint16(b[20:22]))
	default:
		tcpConn.Close()
		return nil, errInvalidProxy
	}

	relayHost := fallbackRelayHost
	if udpAddr.IP != nil && !udpAddr.IP.IsUnspecified() {
		relayHost = udpAddr.IP.String()
	} else if parsed := net.ParseIP(fallbackRelayHost); parsed != nil {
		udpAddr.IP = parsed
	}

	var (
		udpConn net.Conn
		err     error
	)
	if outbound.UsesProxyDevice() {
		udpConn, err = DialUDPWithDeadline(outbound.DeviceOutbound, relayHost, udpAddr.Port, deadline)
	} else if outbound.UsesTunnel() {
		ap := netutil.TCPAddrPort(&net.TCPAddr{IP: udpAddr.IP, Port: udpAddr.Port})
		if !ap.IsValid() || !outbound.TunnelAcceptsAddr(ap.Addr()) {
			tcpConn.Close()
			return nil, errors.New("tunnel cannot reach SOCKS5 UDP relay address")
		}
		udpConn, err = outbound.TunnelEndpoint().DialUDP(ap)
	} else {
		var uladdr *net.UDPAddr
		if laddr != nil {
			uladdr = &net.UDPAddr{IP: laddr.IP}
		}
		udpConn, err = net.DialUDP("udp", uladdr, &udpAddr)
	}
	if err != nil {
		tcpConn.Close()
		return nil, err
	}

	if err = tcpConn.SetDeadline(time.Time{}); err != nil {
		udpConn.Close()
		tcpConn.Close()
		return nil, err
	}
	return socks5.NewUDPConn(udpConn, tcpConn, host, port), nil
}
