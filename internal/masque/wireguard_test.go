//go:build masque && quicgo && wireguard

package masque_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/proxy"
	"github.com/macronut/phantomsocks/internal/proxy/tunproxy"
	"github.com/macronut/phantomsocks/internal/tunnel"
	"github.com/macronut/phantomsocks/internal/wireguard"
)

func TestWireGuardOverConnectIP(t *testing.T) {
	a, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.StdEncoding.EncodeToString
	free, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := free.LocalAddr().String()
	free.Close()
	ob := &config.Outbound{}
	ob.Hints.UDP = config.UDPHintUDP
	srv, err := wireguard.Listen(listen, 1100, enc(a.Bytes()), &tunnel.Settings{Peers: []tunnel.Peer{{IP4Addr: "10.66.0.2", PublicKey: enc(b.PublicKey().Bytes())}}}, tunproxy.StackConfig{
		UDPTargetResolver: func(dst *net.UDPAddr) (string, *config.Outbound) { return dst.IP.String(), ob },
		UDPDialer: func(*config.Outbound, string, int, time.Time) (net.Conn, error) {
			c, d := net.Pipe()
			go func() { defer d.Close(); io.Copy(d, d) }()
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	config.ConfigureOutbounds([]config.OutboundConfig{
		{Name: "default", Protocol: "wireguard", Device: "@masque", MTU: 1100, Address: "198.51.100.10:51820", PrivateKey: enc(b.Bytes()), PublicKey: enc(a.PublicKey().Bytes()), Tunnel: &tunnel.Settings{IP4Addr: "10.66.0.2"}},
		{Name: "masque", Protocol: "connect-ip", Address: "https://masque.example.com/.well-known/masque/ip/{target}/{ipproto}/", Hint: "h3,insecure,ipv4"},
	})
	defer config.Reset()
	wg := config.DefaultOutbound
	if wg == nil || wg.DeviceOutbound == nil || wg.Tunnel == nil {
		t.Fatal("WG route unavailable")
	}
	m, ok := wg.DeviceOutbound.Tunnel.(*masque.ConnectIPEndpoint)
	if !ok {
		t.Fatal("missing CONNECT-IP endpoint")
	}
	pc := masque.ServeTestUDP(t, m)
	defer pc.Close()
	relay, err := net.Dial("udp4", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	deadline := time.Now().Add(9 * time.Second)
	relay.SetDeadline(deadline)
	pc.SetDeadline(deadline)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err = relay.Write(buf[:n]); err != nil {
				return
			}
			n, err = relay.Read(buf)
			if err != nil {
				return
			}
			if _, err = pc.WriteTo(buf[:n], from); err != nil {
				return
			}
		}
	}()
	c, err := proxy.DialUDP(wg, "192.0.2.9", 9000)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(deadline)
	if _, err = c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	var data [5]byte
	if _, err = io.ReadFull(c, data[:]); err != nil || string(data[:]) != "hello" {
		t.Fatalf("WG over MASQUE echo %q: %v", data, err)
	}
}
