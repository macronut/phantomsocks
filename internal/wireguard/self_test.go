//go:build wireguard

package wireguard_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/proxy/httpproxy"
	"github.com/macronut/phantomsocks/internal/proxy/socksproxy"
	"github.com/macronut/phantomsocks/internal/proxy/tunproxy"
	"github.com/macronut/phantomsocks/internal/socks5"
	"github.com/macronut/phantomsocks/internal/tunnel"
	"github.com/macronut/phantomsocks/internal/wireguard"
)

// Record application writes while forwarding them to the real encrypted link.
type observedTunnel struct {
	tunnel.Endpoint
	writes []int
}

type observedConn struct {
	net.Conn
	owner *observedTunnel
}

func (e *observedTunnel) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	c, err := e.Endpoint.DialTCP(ctx, addr)
	if err != nil {
		return nil, err
	}
	return &observedConn{c, e}, nil
}

func (c *observedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.owner.writes = append(c.owner.writes, n)
	return n, err
}

// Exercise both production forwarding paths without an external peer or DNS.
// The domain selects WG on the client. The decrypted IP selects the local echo service on
// the server, so the two endpoints can share one routing table.
func TestWireGuardSelfConnect(t *testing.T) {
	for _, via := range []string{"native", "direct", "redirect", "wireguard", "socks5", "http"} {
		t.Run(via, func(t *testing.T) { selfConnect(t, via) })
	}
}

func selfConnect(t *testing.T, via string) {

	a, b := wireguard.NewTestKey(t), wireguard.NewTestKey(t)
	enc := base64.StdEncoding.EncodeToString
	psk := enc(wireguard.NewTestKey(t).Bytes())
	const ip = "10.77.0.2"
	defer config.Reset()
	srv, err := wireguard.Listen("127.0.0.1:0", 0, enc(a.Bytes()), &tunnel.Settings{
		Peers: []tunnel.Peer{{PublicKey: enc(b.PublicKey().Bytes()), PresharedKey: psk, IP4Addr: ip}},
	}, tunproxy.StackConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	stat := func(key string) int { return srv.Stat(t, key) }
	addr := "127.0.0.1:" + strconv.Itoa(stat("listen_port"))
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var device string
	peerAddr := addr
	outer := config.OutboundConfig{Name: "outer", Protocol: via}
	if via != "native" {
		device = "@outer"
	}
	switch via {
	case "http":
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go httpproxy.Serve(c)
			}
		}()
		outer.Address = ln.Addr().String()
		outer.Hint = "udp"
		addr = "peer.invalid:51820"
	case "socks5":
		outer.Address = testSOCKSRelay(t, addr)
		addr = "peer.invalid:51820"
	case "redirect":
		outer.Address = addr
		addr = "not-resolved.invalid:12345"
	case "wireguard":
		server, client := wireguard.NewTestKey(t), wireguard.NewTestKey(t)
		relay := &config.Outbound{Protocol: config.ProtocolRedirect, Address: addr}
		relay.Hints.UDP = config.UDPHintUDP
		hop, err := wireguard.Listen("127.0.0.1:0", 0, enc(server.Bytes()), &tunnel.Settings{Peers: []tunnel.Peer{{PublicKey: enc(client.PublicKey().Bytes()), IP4Addr: "10.88.0.2"}}}, tunproxy.StackConfig{
			UDPTargetResolver: func(dst *net.UDPAddr) (string, *config.Outbound) { return dst.IP.String(), relay },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer hop.Close()
		defer func() {
			rx, tx := hop.Stat(t, "rx_bytes"), hop.Stat(t, "tx_bytes")
			t.Logf("outer WG rx=%d tx=%d", rx, tx)
			if rx < 65536 || tx < 65536 {
				t.Error("missing outer traffic")
			}
		}()
		outer.Address = "127.0.0.1:" + strconv.Itoa(hop.Stat(t, "listen_port"))
		outer.PrivateKey = enc(client.Bytes())
		outer.PublicKey = enc(server.PublicKey().Bytes())
		outer.Tunnel = &tunnel.Settings{IP4Addr: "10.88.0.2"}
		addr = "192.0.2.88:51820"
	}
	routes := []config.OutboundConfig{
		{Name: "default", Hint: "udp", Protocol: "redirect", Address: tcp.Addr().String()},
		{Name: "wg", Device: device, MTU: 1280, Protocol: "wireguard", Hint: "tcp-frag,tls-frag,tls-subfrag", Address: addr, Timeout: 5000, PrivateKey: enc(b.Bytes()), PublicKey: enc(a.PublicKey().Bytes()), Tunnel: &tunnel.Settings{
			IP4Addr: ip, PresharedKey: psk,
		}},
	}
	if device != "" {
		routes = append(routes, outer)
	}
	routes = append(routes, config.OutboundConfig{Name: "relay", Protocol: "redirect", Address: peerAddr, Hint: "udp"})
	config.ConfigureOutbounds(routes)
	profile := filepath.Join(t.TempDir(), "self.conf")
	if err = os.WriteFile(profile, []byte("[default]\n[wg]\n127.0.0.1/32\nwg.test=192.0.2.11\nexample.com=192.0.2.11\n[relay]\npeer.invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = config.LoadProfile(profile); err != nil {
		t.Fatal(err)
	}
	wg, _ := config.DefaultProfile.GetOutbound("wg.test")
	if wg == nil || wg.Protocol != config.ProtocolWireGuard || wg.TunnelEndpoint() == nil {
		t.Fatal("domain did not select WireGuard")
	}
	observed := &observedTunnel{Endpoint: wg.Tunnel}
	wg.Tunnel = observed
	if ob := config.DefaultProfile.GetOutboundByIP(net.ParseIP("192.0.2.11")); ob == nil || ob.Protocol != config.ProtocolRedirect {
		t.Fatal("inner destination must select redirect")
	}
	serveEcho := func(cfg *tls.Config) {
		c, err := tcp.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(8 * time.Second))
		if cfg != nil {
			c = tls.Server(c, cfg)
		}
		io.Copy(c, c)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, src, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err = udp.WriteTo(buf[:n], src); err != nil {
				return
			}
		}
	}()
	for _, proto := range []string{"tcp", "udp"} {
		t.Run(proto, func(t *testing.T) {
			rx, tx := stat("rx_bytes"), stat("tx_bytes")
			var c net.Conn
			var err error
			size := 1024
			var initial []byte
			if proto == "tcp" {
				go serveEcho(nil)
				size = 65536
				initial = []byte("GET / HTTP/1.1\r\nHost: wg.test\r\n\r\n")
				c, _, err = proxy.DialTCP(wg, "wg.test", tcp.Addr().(*net.TCPAddr).Port, initial, bytes.Index(initial, []byte("wg.test")), len("wg.test"))
			} else {
				c, err = proxy.DialUDP(wg, "wg.test", udp.LocalAddr().(*net.UDPAddr).Port)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			if len(initial) > 0 {
				t.Logf("inner TCP writes: %v", observed.writes)
				if len(observed.writes) < 2 {
					t.Fatal("initial payload was not split")
				}
				got := make([]byte, len(initial))
				if _, err = io.ReadFull(c, got); err != nil || !bytes.Equal(got, initial) {
					t.Fatalf("initial echo mismatch: %v", err)
				}
			}
			data := make([]byte, size)
			rand.Read(data)
			data[0] = 0x41
			if _, err = c.Write(data); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, size)
			if _, err = io.ReadFull(c, reply); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, reply) {
				t.Fatal("echo mismatch")
			}
			var received, sent int
			for deadline := time.Now().Add(200 * time.Millisecond); ; time.Sleep(2 * time.Millisecond) {
				received, sent = stat("rx_bytes")-rx, stat("tx_bytes")-tx
				if (received >= size && sent >= size) || time.Now().After(deadline) {
					break
				}
			}
			t.Logf("echo=%d bytes, WG rx=%d tx=%d", size, received, sent)
			if received < size || sent < size {
				t.Fatal("traffic bypassed WireGuard")
			}
		})
	}
	t.Run("tls", func(t *testing.T) {
		const flags = config.TLSHintFrag | config.TLSHintSubFrag
		if wg.Hints.TLS&flags != flags {
			t.Fatal("missing TLS fragmentation flags")
		}
		// Use the local Go test certificate for example.com.
		fixture := httptest.NewTLSServer(nil)
		defer fixture.Close()
		roots := x509.NewCertPool()
		roots.AddCert(fixture.Certificate())
		go serveEcho(&tls.Config{Certificates: fixture.TLS.Certificates})
		client, relay := net.Pipe()
		defer client.Close()
		client.SetDeadline(time.Now().Add(8 * time.Second))
		done := make(chan struct{})
		go func() {
			defer close(done)
			proxy.TCPRedirect(relay, tcp.Addr().(*net.TCPAddr), "example.com", nil)
		}()
		c := tls.Client(client, &tls.Config{RootCAs: roots, ServerName: "example.com", CurvePreferences: []tls.CurveID{tls.X25519}})
		if err := c.Handshake(); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		var reply [5]byte
		if _, err := io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "hello" {
			t.Fatalf("TLS echo: %q %v", reply, err)
		}
		t.Log("verified handshake and echo", tls.VersionName(c.ConnectionState().Version))
		client.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("relay did not stop")
		}
	})
}

// Use the production UDP ASSOCIATE handler and a loopback-only relay.
// The peer name must reach the relay intact, without a local DNS lookup.
func testSOCKSRelay(t *testing.T, server string) string {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pc, err := net.ListenPacket("udp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	remote, err := net.Dial("udp4", server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { remote.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go socksproxy.Serve(c)
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		first := true
		for {
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			h := socks5.UDPHeaderLen(buf[:n])
			if h < 7 || buf[3] != 3 || string(buf[5:h-2]) != "peer.invalid" {
				return
			}
			if first {
				first = false
				header := bytes.Clone(buf[:h])
				go func() {
					out := make([]byte, 2048)
					copy(out, header)
					for {
						n, err := remote.Read(out[len(header):])
						if err != nil {
							return
						}
						if _, err = pc.WriteTo(out[:len(header)+n], src); err != nil {
							return
						}
					}
				}()
			}
			if _, err = remote.Write(buf[h:n]); err != nil {
				return
			}
		}
	}()
	return ln.Addr().String()
}
