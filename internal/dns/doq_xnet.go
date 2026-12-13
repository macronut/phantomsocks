//go:build !quicgo

package dns

import (
	"context"
	"crypto/tls"

	xquic "golang.org/x/net/quic"
)

const doqBackendName = "x/net/quic"

type xnetDoQConn struct {
	ep   *xquic.Endpoint
	conn *xquic.Conn
}

func dialDoQ(ctx context.Context, address string, tlsConf *tls.Config, packetConnFn QUICPacketConnFunc, keepAlive bool) (doqConn, error) {
	pconn, remoteAddr, network, err := openDoQPacketConn(ctx, address, tlsConf.ServerName, doqDefaultPort, packetConnFn)
	if err != nil {
		return nil, err
	}

	ep, err := xquic.NewEndpoint(pconn, nil)
	if err != nil {
		pconn.Close()
		return nil, err
	}

	qcfg := &xquic.Config{
		TLSConfig:        tlsConf.Clone(),
		HandshakeTimeout: dnsDialTimeout,
		MaxIdleTimeout:   doqIdleTimeout,
	}
	if keepAlive {
		qcfg.KeepAlivePeriod = dnsKeepAliveProbe
	}

	conn, err := ep.Dial(ctx, network, remoteAddr.String(), qcfg)
	if err != nil {
		closeCtx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = ep.Close(closeCtx)
		return nil, err
	}

	return &xnetDoQConn{ep: ep, conn: conn}, nil
}

func (c *xnetDoQConn) exchange(ctx context.Context, frame []byte) ([]byte, error) {
	stream, err := c.conn.NewStream(ctx)
	if err != nil {
		return nil, err
	}
	stream.SetWriteContext(ctx)
	stream.SetReadContext(ctx)

	if _, err := stream.Write(frame); err != nil {
		stream.CloseRead()
		_ = stream.CloseWrite()
		return nil, err
	}
	if err := stream.CloseWrite(); err != nil {
		stream.CloseRead()
		return nil, err
	}

	resp, err := readFramedDNS(stream)
	stream.CloseRead()
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *xnetDoQConn) close() error {
	c.conn.Abort(nil)
	closeCtx, cancel := context.WithCancel(context.Background())
	cancel()
	return c.ep.Close(closeCtx)
}
