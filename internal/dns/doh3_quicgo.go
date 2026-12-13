//go:build quicgo

package dns

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"sync"

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const doh3Supported = true

type doh3Client struct {
	mu     sync.Mutex
	tr     *http3.Transport
	client *http.Client
}

func (c *doh3Client) close() {
	c.mu.Lock()
	tr := c.tr
	c.tr = nil
	c.client = nil
	c.mu.Unlock()
	if tr != nil {
		_ = tr.Close()
	}
}

func (u *Upstream) buildH3Transport(packetConnFn QUICPacketConnFunc, keepAlive bool) *http3.Transport {
	qcfg := &quicgo.Config{
		HandshakeIdleTimeout: dnsDialTimeout,
		MaxIdleTimeout:       doqIdleTimeout,
	}
	if keepAlive {
		qcfg.KeepAlivePeriod = dnsKeepAliveProbe
	}
	return &http3.Transport{
		TLSClientConfig: u.tlsConfig().Clone(),
		QUICConfig:      qcfg,
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quicgo.Config) (*quicgo.Conn, error) {
			pconn, remoteAddr, _, err := openDoQPacketConn(ctx, addr, tlsCfg.ServerName, "443", packetConnFn)
			if err != nil {
				return nil, err
			}
			tr := &quicgo.Transport{Conn: pconn}
			conn, err := tr.Dial(ctx, remoteAddr, tlsCfg, cfg)
			if err != nil {
				_ = pconn.Close()
				_ = tr.Close()
				return nil, err
			}
			go func() {
				<-conn.Context().Done()
				_ = pconn.Close()
				_ = tr.Close()
			}()
			return conn, nil
		},
	}
}

func (u *Upstream) getOrCreateH3Client(packetConnFn QUICPacketConnFunc) *http.Client {
	u.h3.mu.Lock()
	defer u.h3.mu.Unlock()
	if u.h3.client != nil {
		return u.h3.client
	}
	tr := u.buildH3Transport(packetConnFn, true)
	u.h3.tr = tr
	u.h3.client = &http.Client{
		Timeout:   dnsDialTimeout,
		Transport: tr,
	}
	return u.h3.client
}

func (u *Upstream) lookupHTTPS3(request []byte, dialers *Dialers) ([]byte, error) {
	req, err := newDoHRequest(u.URL, request)
	if err != nil {
		return nil, err
	}

	var client *http.Client
	if u.Options.Hints&HintKeepAlive != 0 {
		client = u.getOrCreateH3Client(dialers.packetConnFunc())
	} else {
		tr := u.buildH3Transport(dialers.packetConnFunc(), false)
		defer tr.Close()
		client = &http.Client{
			Timeout:   dnsDialTimeout,
			Transport: tr,
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return io.ReadAll(resp.Body)
}
