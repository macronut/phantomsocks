//go:build quicgo

package dns

import (
	"context"
	"crypto/tls"
	"net"

	quicgo "github.com/quic-go/quic-go"
)

const doqBackendName = "quic-go"

type quicgoDoQConn struct {
	tr    *quicgo.Transport
	conn  *quicgo.Conn
	pconn net.PacketConn
}

func dialDoQ(ctx context.Context, address string, tlsConf *tls.Config, packetConnFn QUICPacketConnFunc, keepAlive bool) (doqConn, error) {
	pconn, remoteAddr, _, err := openDoQPacketConn(ctx, address, tlsConf.ServerName, doqDefaultPort, packetConnFn)
	if err != nil {
		return nil, err
	}

	tr := &quicgo.Transport{Conn: pconn}
	qcfg := &quicgo.Config{
		HandshakeIdleTimeout: dnsDialTimeout,
		MaxIdleTimeout:       doqIdleTimeout,
	}
	if keepAlive {
		qcfg.KeepAlivePeriod = dnsKeepAliveProbe
	}

	conn, err := tr.Dial(ctx, remoteAddr, tlsConf.Clone(), qcfg)
	if err != nil {
		_ = pconn.Close()
		_ = tr.Close()
		return nil, err
	}

	return &quicgoDoQConn{tr: tr, conn: conn, pconn: pconn}, nil
}

func (c *quicgoDoQConn) exchange(ctx context.Context, frame []byte) ([]byte, error) {
	stream, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}

	if _, err := stream.Write(frame); err != nil {
		stream.CancelWrite(0)
		stream.CancelRead(0)
		return nil, err
	}
	if err := stream.Close(); err != nil {
		stream.CancelRead(0)
		return nil, err
	}

	resp, err := readFramedDNS(stream)
	if err != nil {
		stream.CancelRead(0)
		return nil, err
	}
	return resp, nil
}

func (c *quicgoDoQConn) close() error {
	_ = c.conn.CloseWithError(0, "")
	err := c.pconn.Close()
	_ = c.tr.Close()
	return err
}
