//go:build masque

package masque_test

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/proxy/httpproxy"
	"github.com/macronut/phantomsocks/internal/proxy/tunproxy"
	"github.com/macronut/phantomsocks/internal/tunnel"
)

func TestMasqueListener(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, b, 0600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	fixture := httptest.NewTLSServer(nil)
	pair := fixture.TLS.Certificates[0]
	fixture.Close()
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	key := write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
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
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			if _, err = udp.WriteTo(b[:n], from); err != nil {
				return
			}
		}
	}()
	in := config.InboundConfig{Protocol: "masque", Listen: addr, PublicKey: cert, PrivateKey: key, Username: "client", Password: "test-secret"}
	if _, err := masque.Listen(masque.ServerConfig{Listen: "0.0.0.0:0", PublicKey: in.PublicKey, PrivateKey: in.PrivateKey}, tunproxy.StackConfig{}.OpenBridge, httpproxy.OpenConnectUDP); err == nil {
		t.Fatal("accepted unauthenticated public listener")
	}
	routes := []config.OutboundConfig{{Name: "default", Hint: "udp"}, {Name: "echo", Protocol: "redirect", Address: tcp.Addr().String(), Hint: "udp"}}
	for _, v := range []string{"h2", "h3"} {
		for _, kind := range []string{"connect-ip", "connect-udp", "bad-auth"} {
			proto := v
			if kind == "connect-ip" {
				proto = kind
			}
			pass := in.Password
			if kind == "bad-auth" {
				pass = "wrong"
			}
			routes = append(routes, config.OutboundConfig{Name: v + kind, Protocol: proto, Address: "https://" + addr, Hint: v + ",ipv4,ipv6,udp,insecure", Username: in.Username, Password: pass, Timeout: 4000})
		}
	}
	config.ConfigureOutbounds(routes)
	defer config.Reset()
	if err = config.LoadProfile(write("rules", []byte("[echo]\n192.0.2.11/32\n2001:db8::11/128\n"))); err != nil {
		t.Fatal(err)
	}
	srv, err := masque.Listen(in.MasqueConfig(), tunproxy.StackConfig{}.OpenBridge, httpproxy.OpenConnectUDP)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	port := tcp.Addr().(*net.TCPAddr).Port
	for _, v := range []string{"h2", "h3"} {
		if v == "h3" && !masque.ConnectIPHTTP3Supported() {
			continue
		}
		for _, kind := range []string{"connect-ip", "connect-udp", "bad-auth"} {
			t.Run(v+"/"+kind, func(t *testing.T) {
				ob := config.GetOutboundByName(v + kind)
				if ob == nil {
					t.Fatal("missing route")
				}
				check := func(c net.Conn, err error, size int) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(5 * time.Second))
					b := bytes.Repeat([]byte("x"), size)
					if _, err = c.Write(b); err != nil {
						t.Fatal(err)
					}
					got := make([]byte, len(b))
					if _, err = io.ReadFull(c, got); err != nil || !bytes.Equal(got, b) {
						t.Fatalf("echo failed %v", err)
					}
				}
				if kind == "bad-auth" {
					c, err := proxy.DialUDP(ob, "127.0.0.1", port)
					if err == nil {
						c.Close()
						t.Fatal("accepted bad credentials")
					}
					if !strings.Contains(err.Error(), "407") {
						t.Fatalf("expected 407: %v", err)
					}
					return
				}
				if kind == "connect-ip" {
					for _, host := range []string{"192.0.2.11", "2001:db8::11"} {
						c, _, err := proxy.DialTCP(ob, host, port, nil, 0, 0)
						size := 65536
						if v == "h2" {
							size = 512 << 10 // Exercise repeated stream and connection WINDOW_UPDATEs.
						}
						check(c, err, size)
						u, err := proxy.DialUDP(ob, host, port)
						check(u, err, 1024)
					}
				} else {
					u, err := proxy.DialUDP(ob, "127.0.0.1", port)
					if v == "h2" && err == nil {
						defer u.Close()
						second, err := proxy.DialUDP(ob, "127.0.0.1", port)
						check(second, err, 2048)
					}
					check(u, err, 1024)
				}
			})
		}
	}
}

func TestMasqueSingleStack(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, b, 0600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	fixture := httptest.NewTLSServer(nil)
	pair := fixture.TLS.Certificates[0]
	fixture.Close()
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	key := write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	port := tcp.Addr().(*net.TCPAddr).Port

	cases := []struct {
		name     string
		settings *tunnel.Settings
		allow    string
		deny     string
	}{
		{name: "ipv4-only", settings: &tunnel.Settings{IP4Addr: "10.200.0.2"}, allow: "192.0.2.11", deny: "2001:db8::11"},
		{name: "ipv6-only", settings: &tunnel.Settings{IP6Addr: "fd00:200::2"}, allow: "2001:db8::11", deny: "192.0.2.11"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			ln.Close()

			in := config.InboundConfig{
				Protocol:   "masque",
				Listen:     addr,
				PublicKey:  cert,
				PrivateKey: key,
				Tunnel:     tc.settings,
			}
			srv, err := masque.Listen(in.MasqueConfig(), tunproxy.StackConfig{}.OpenBridge, httpproxy.OpenConnectUDP)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			config.ConfigureOutbounds([]config.OutboundConfig{
				{Name: "default"},
				{Name: "echo", Protocol: "redirect", Address: tcp.Addr().String()},
				{Name: "cip", Protocol: "connect-ip", Address: "https://" + addr, Hint: "h2,ipv4,ipv6,insecure", Timeout: 4000},
			})
			defer config.Reset()
			if err := config.LoadProfile(write(tc.name+".rules", []byte("[echo]\n192.0.2.11/32\n2001:db8::11/128\n"))); err != nil {
				t.Fatal(err)
			}

			ob := config.GetOutboundByName("cip")
			c, _, err := proxy.DialTCP(ob, tc.allow, port, nil, 0, 0)
			if err != nil {
				t.Fatalf("expected %s to succeed: %v", tc.allow, err)
			}
			c.SetDeadline(time.Now().Add(5 * time.Second))
			msg := []byte("single-stack-ok")
			if _, err := c.Write(msg); err != nil {
				c.Close()
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
				c.Close()
				t.Fatalf("echo mismatch: %q %v", got, err)
			}
			c.Close()

			if denied, _, err := proxy.DialTCP(ob, tc.deny, port, nil, 0, 0); err == nil {
				denied.Close()
				t.Fatalf("expected %s to fail on %s server", tc.deny, tc.name)
			}
		})
	}
}
