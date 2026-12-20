//go:build wireguard

package wireguard_test

import (
	"context"

	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strconv"

	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/proxy/tunproxy"
	"github.com/macronut/phantomsocks/internal/tunnel"
	"github.com/macronut/phantomsocks/internal/wireguard"
)

func TestWireGuardInbound(t *testing.T) {

	server, client := wireguard.NewTestKey(t), wireguard.NewTestKey(t)
	enc := base64.StdEncoding.EncodeToString
	psk := enc(wireguard.NewTestKey(t).Bytes())
	peer := tunnel.Peer{PublicKey: enc(client.PublicKey().Bytes()), IP4Addr: "10.1.0.2", IP6Addr: "fd01::2/128", PresharedKey: psk}
	in := config.InboundConfig{Listen: "127.0.0.1:0", PrivateKey: enc(server.Bytes()), Tunnel: &tunnel.Settings{Peers: []tunnel.Peer{peer}}}
	dup := peer
	dup.PublicKey = enc(wireguard.NewTestKey(t).PublicKey().Bytes())
	in.Tunnel.Peers = append(in.Tunnel.Peers, dup)
	if _, err := wireguard.Listen(in.Listen, in.MTU, in.PrivateKey, in.Tunnel, tunproxy.StackConfig{}); err == nil {
		t.Fatal("accepted duplicate peer IP")
	}
	in.Tunnel.Peers = in.Tunnel.Peers[:1]
	echo := func(c net.Conn) { defer c.Close(); io.Copy(c, c) }
	ob := &config.Outbound{}
	ob.Hints.UDP = config.UDPHintUDP
	srv, err := wireguard.Listen(in.Listen, in.MTU, in.PrivateKey, in.Tunnel, tunproxy.StackConfig{
		TCPHandler:        func(c net.Conn, dst *net.TCPAddr) { echo(c) },
		UDPTargetResolver: func(dst *net.UDPAddr) (string, *config.Outbound) { return dst.IP.String(), ob },
		UDPDialer: func(_ *config.Outbound, _ string, _ int, _ time.Time) (net.Conn, error) {
			a, b := net.Pipe()
			go echo(b)
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	port := strconv.Itoa(srv.Stat(t, "listen_port"))
	var settings tunnel.Settings
	if err = json.Unmarshal([]byte(`{"keepalive":25}`), &settings); err != nil || settings.Keepalive != 25 {
		t.Fatal("keepalive not parsed")
	}
	settings.IP4Addr = peer.IP4Addr
	settings.IP6Addr = peer.IP6Addr
	settings.PresharedKey = psk
	ep, err := wireguard.NewOutbound(tunnel.Config{
		Peer:       "127.0.0.1:" + port,
		PrivateKey: enc(client.Bytes()),
		PublicKey:  enc(server.PublicKey().Bytes()),
		Settings:   &settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	roundTrip := func(c net.Conn, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		deadline, _ := ctx.Deadline()
		c.SetDeadline(deadline)
		if _, err = c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		var buf [5]byte
		if _, err = io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "hello" {
			t.Fatalf("echo %v %q", err, buf)
		}
	}
	roundTrip(ep.DialTCP(ctx, netip.MustParseAddrPort("192.0.2.11:8080")))
	roundTrip(ep.DialUDP(netip.MustParseAddrPort("[2001:db8::99]:9090")))
	srv.Close()
}
