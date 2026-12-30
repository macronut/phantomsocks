//go:build masque

package masque

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"

	"net"
	"net/http"
	"net/netip"

	"strings"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/quic"
)

type server struct {
	cfg    ServerConfig
	bridge OpenBridge
	udp    OpenUDP
	ips    [2]netip.Prefix
	auth   [32]byte
	h2     h2Listener
	tcp    net.Listener
	h3     io.Closer
	once   sync.Once
}

func Listen(cfg ServerConfig, bridge OpenBridge, udp OpenUDP) (io.Closer, error) {
	cert := strings.TrimSpace(cfg.PublicKey)
	key := strings.TrimSpace(cfg.PrivateKey)
	if cert == "" || key == "" {
		return nil, errors.New("masque requires public_key and private_key")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	return listenTLS(cfg, bridge, udp, pair)
}

func listenTLS(cfg ServerConfig, bridge OpenBridge, udp OpenUDP, pair tls.Certificate) (*server, error) {
	if cfg.Listen == "" || bridge == nil || udp == nil {
		return nil, errors.New("missing MASQUE listener or forwarding backend")
	}
	if cfg.MTU == 0 {
		cfg.MTU = connectIPDefaultMTU
	}
	if cfg.MTU < connectIPMinMTU || cfg.MTU > connectIPMaxMTU {
		return nil, errors.New("invalid MASQUE MTU")
	}
	s := &server{cfg: cfg, bridge: bridge, udp: udp}
	if (cfg.Username == "") != (cfg.Password == "") || strings.Contains(cfg.Username, ":") {
		return nil, errors.New("set both username and password for MASQUE")
	}
	if cfg.Username != "" {
		s.auth = sha256.Sum256([]byte("Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.Username+":"+cfg.Password))))
	} else {
		host, _, err := net.SplitHostPort(cfg.Listen)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return nil, errors.New("non-loopback MASQUE listeners require username and password")
		}
	}
	var v4, v6 string
	if cfg.Tunnel == nil || (strings.TrimSpace(cfg.Tunnel.IP4Addr) == "" && strings.TrimSpace(cfg.Tunnel.IP6Addr) == "") {
		v4, v6 = "10.200.0.2", "fd00:200::2"
	} else {
		v4, v6 = cfg.Tunnel.IP4Addr, cfg.Tunnel.IP6Addr
	}
	var err error
	s.ips[0], err = parseOptionalTunnelIPv4(v4)
	if err != nil {
		return nil, err
	}
	s.ips[1], err = parseOptionalTunnelIPv6(v6)
	if err != nil {
		return nil, err
	}
	for _, p := range s.ips {
		if p.IsValid() && (!p.IsSingleIP() || !p.Addr().IsGlobalUnicast()) {
			return nil, errors.New("masque requires unicast host addresses (/32 or /128)")
		}
	}
	s.tcp, err = net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	addr := s.tcp.Addr().String()
	if ConnectIPHTTP3Supported() {
		s.h3, err = startHTTP3(addr, pair, s)
		if err != nil {
			s.tcp.Close()
			return nil, err
		}
	}
	go s.h2.serve(s.tcp, pair, s)
	return s, nil
}

func (s *server) Close() error {
	s.once.Do(func() {
		s.tcp.Close()
		s.h2.close()
		if s.h3 != nil {
			s.h3.Close()
		}
	})
	return nil
}

type datagramStream interface {
	io.ReadWriteCloser
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.TLS == nil {
		http.NotFound(w, r)
		return
	}
	if s.cfg.Username != "" {
		got := sha256.Sum256([]byte(r.Header.Get("Proxy-Authorization")))
		if subtle.ConstantTimeCompare(got[:], s.auth[:]) != 1 {
			w.Header().Set("Proxy-Authenticate", `Basic realm="masque"`)
			http.Error(w, "proxy authentication required", 407)
			return
		}
	}
	proto := r.Header.Get(":protocol")
	if r.ProtoMajor == 3 {
		proto = r.Proto
	}
	ok, err := quic.ParseCapsuleProtocolHeader(r.Header.Values(capsuleProtocolHeader))
	if !ok || err != nil {
		http.Error(w, "expected Capsule-Protocol", 400)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	out := make(chan []byte, 512)
	var inject func([]byte) error
	switch proto {
	case connectIPProtocol:
		if r.URL.Path != connectIPDefaultPath {
			http.NotFound(w, r)
			return
		}
		bridge, err := s.bridge(s.cfg.MTU, func(p []byte, family int) {
			if (family == 4 && !s.ips[0].IsValid()) || (family == 6 && !s.ips[1].IsValid()) {
				return
			}
			if ctx.Err() != nil || len(out) >= cap(out) {
				return
			}
			select {
			case out <- bytes.Clone(p):
			case <-ctx.Done():
			default:
			}
		})
		if err != nil {
			http.Error(w, "forwarding unavailable", 503)
			return
		}
		defer bridge.Close()
		inject = func(p []byte) error {
			if len(p) > s.cfg.MTU || !s.validSource(p) {
				return nil
			}
			return bridge.InjectInbound(p)
		}
	case "connect-udp":
		c, status := s.udp(r.URL.EscapedPath())
		if status != 0 {
			http.Error(w, http.StatusText(status), status)
			return
		}
		defer c.Close()
		const masqueConnectUDPIdleTimeout = 2 * time.Minute
		udpDL := netutil.NewDeadlineThrottler(masqueConnectUDPIdleTimeout)
		_ = udpDL.ForceRead(c)
		inject = func(p []byte) error {
			_ = udpDL.RefreshRead(c)
			_, err := c.Write(p)
			return err
		}
		go func() {
			defer cancel()
			bufPtr := netutil.GetUDPBuf()
			defer netutil.PutUDPBuf(bufPtr)
			buf := (*bufPtr)[:65535]
			for {
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				_ = udpDL.RefreshRead(c)
				select {
				case out <- bytes.Clone(buf[:n]):
				case <-ctx.Done():
					return
				}
			}
		}()
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set(capsuleProtocolHeader, "?1")
	w.WriteHeader(200)
	w.(http.Flusher).Flush()
	var rd io.Reader = r.Body
	var wr io.Writer = w
	var stream datagramStream
	if r.ProtoMajor == 3 {
		stream = takeHTTP3Stream(w)
		if stream == nil {
			return
		}
		defer stream.Close()
		rd, wr = stream, stream
	}
	s.transfer(ctx, proto, rd, wr, stream, out, inject)
}

func (s *server) validSource(p []byte) bool {
	if len(p) < 20 {
		return false
	}
	switch p[0] >> 4 {
	case 4:
		return s.ips[0].IsValid() && netip.AddrFrom4([4]byte(p[12:16])) == s.ips[0].Addr()
	case 6:
		return s.ips[1].IsValid() && len(p) >= 40 && netip.AddrFrom16([16]byte(p[8:24])) == s.ips[1].Addr()
	}
	return false
}
