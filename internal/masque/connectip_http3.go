//go:build masque && quicgo

package masque

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/quic"
)

const (
	connectIPInitialPacketSize = 1242
	noErrorCode                = quicgo.ApplicationErrorCode(http3.ErrCodeNoError)
)

// ConnectIPHTTP3Supported reports whether this binary supports RFC 9484 CONNECT-IP over HTTP/3 (-tags "masque quicgo").
func ConnectIPHTTP3Supported() bool {
	return true
}

func openOuterPacketConn(
	ctx context.Context,
	custom PacketConnOpener,
	host string,
	port int,
	device string,
	quicOpts quic.WriteOptions,
	quicFrag bool,
) (net.PacketConn, *net.UDPAddr, error) {
	if custom != nil {
		return custom(ctx, host, port, device, quicOpts, quicFrag)
	}
	if DefaultPacketConnOpener != nil {
		return DefaultPacketConnOpener(ctx, host, port, device, quicOpts, quicFrag)
	}
	var (
		ip   net.IP
		zone string
	)
	if parsed := net.ParseIP(host); parsed != nil {
		ip = parsed
	} else {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, nil, err
		}
		if len(ips) == 0 {
			return nil, nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		ip = ips[0].IP
		zone = ips[0].Zone
	}
	remote := &net.UDPAddr{IP: ip, Port: port, Zone: zone}
	network := "udp6"
	if ip.To4() != nil {
		network = "udp4"
	}
	listenAddr := ":0"
	if device != "" {
		localTCP, err := netutil.GetLocalTCPAddr(device, ip.To4() == nil)
		if err != nil {
			return nil, nil, err
		}
		listenAddr = net.JoinHostPort(localTCP.IP.String(), "0")
	}
	pconn, err := net.ListenPacket(network, listenAddr)
	if err != nil {
		return nil, nil, err
	}
	if quicFrag || quicOpts != (quic.WriteOptions{}) {
		pconn = quic.WrapPacketConn(pconn, quicOpts, quicFrag)
	}
	return pconn, remote, nil
}

func (m *ConnectIPEndpoint) establishHTTP3Session(ctx context.Context) (*connectIPSession, error) {
	tlsCfg, err := buildTLSConfig(m.serverName(), http3.NextProtoH3, tls.VersionTLS13, m.insecure, m.clientKey, m.pinnedPubKey)
	if err != nil {
		return nil, err
	}

	pconn, remoteAddr, err := openOuterPacketConn(ctx, m.openPacketConn, m.host, m.port, m.device, m.quicOptions, m.quicFragment)
	if err != nil {
		return nil, fmt.Errorf("open connect-ip UDP socket for %s:%d: %w", m.host, m.port, err)
	}

	tr := &quicgo.Transport{Conn: pconn}
	qcfg := &quicgo.Config{
		EnableDatagrams:      true,
		InitialPacketSize:    connectIPInitialPacketSize,
		HandshakeIdleTimeout: m.handshakeTimeout(),
		MaxIdleTimeout:       defaultIdleTimeout,
		KeepAlivePeriod:      defaultKeepAlive,
	}

	qconn, err := tr.Dial(ctx, remoteAddr, tlsCfg, qcfg)
	if err != nil {
		_ = pconn.Close()
		_ = tr.Close()
		return nil, fmt.Errorf("dial connect-ip QUIC %s: %w", remoteAddr, err)
	}

	h3Tr := &http3.Transport{EnableDatagrams: true}
	h3Conn := h3Tr.NewClientConn(qconn)

	var (
		reqStream *http3.RequestStream
		closeOnce sync.Once
	)
	closeTransport := func() {
		closeOnce.Do(func() {
			if reqStream != nil {
				reqStream.CancelRead(0)
				_ = reqStream.Close()
			}
			_ = h3Conn.CloseWithError(noErrorCode, "")
			_ = qconn.CloseWithError(0, "")
			_ = pconn.Close()
			_ = tr.Close()
		})
	}

	select {
	case <-h3Conn.ReceivedSettings():
	case <-ctx.Done():
		closeTransport()
		return nil, fmt.Errorf("wait for connect-ip HTTP/3 SETTINGS: %w", ctx.Err())
	case <-qconn.Context().Done():
		closeTransport()
		return nil, fmt.Errorf("connect-ip QUIC closed before SETTINGS: %w", context.Cause(qconn.Context()))
	}

	settings := h3Conn.Settings()
	if !settings.EnableExtendedConnect {
		closeTransport()
		return nil, errors.New("connect-ip server does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220)")
	}
	if !settings.EnableDatagrams {
		closeTransport()
		return nil, errors.New("connect-ip server does not advertise SETTINGS_H3_DATAGRAM (RFC 9297)")
	}

	reqStream, err = h3Conn.OpenRequestStream(ctx)
	if err != nil {
		closeTransport()
		return nil, fmt.Errorf("open connect-ip request stream: %w", err)
	}

	req := (&http.Request{
		Method: http.MethodConnect,
		Proto:  connectIPProtocol,
		URL:    m.targetURL,
		Host:   m.targetURL.Host,
		Header: make(http.Header),
	}).WithContext(ctx)
	req.Header.Set(capsuleProtocolHeader, "?1")
	if m.authorization != "" {
		req.Header.Set("Proxy-Authorization", m.authorization)
	}

	stopReqWatch := context.AfterFunc(ctx, func() {
		reqStream.CancelRead(0)
		reqStream.CancelWrite(0)
	})
	if err := reqStream.SendRequestHeader(req); err != nil {
		stopReqWatch()
		closeTransport()
		return nil, fmt.Errorf("send connect-ip request: %w", err)
	}

	resp, err := reqStream.ReadResponse()
	stopReqWatch()
	if err != nil {
		closeTransport()
		return nil, fmt.Errorf("read connect-ip response: %w", err)
	}
	if err := m.validateConnectIPResponse(resp); err != nil {
		closeTransport()
		return nil, err
	}

	sendDatagram := func(b []byte) error {
		err := reqStream.SendDatagram(b)
		if tooLarge, ok := errors.AsType[*quicgo.DatagramTooLargeError](err); ok {
			return &datagramTooLargeError{MaxDatagramPayloadSize: tooLarge.MaxDatagramPayloadSize}
		}
		return err
	}

	sessCtx, sessCancel := context.WithCancel(m.ctx)
	return m.startSession(ctx, sessCtx, sessCancel, reqStream, reqStream, sendDatagram, reqStream.ReceiveDatagram, closeTransport)
}
