//go:build wireguard

package wireguard

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"strconv"

	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

func TestPeerTraffic(t *testing.T) {

	a, b := NewTestKey(t), NewTestKey(t)
	enc := base64.StdEncoding.EncodeToString
	psk := enc(NewTestKey(t).Bytes())
	open := func(sk, peer *ecdh.PrivateKey, id, port string) *endpoint {
		ep, err := NewOutbound(tunnel.Config{
			Peer:       "127.0.0.1:" + port,
			PrivateKey: enc(sk.Bytes()),
			PublicKey:  enc(peer.PublicKey().Bytes()),
			Settings: &tunnel.Settings{
				PresharedKey: psk,
				IP4Addr:      "10.7.0." + id + "/24",
				IP6Addr:      "fd00::" + id + "/64",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ep.Close() })
		return ep.(*endpoint)
	}
	server := open(a, b, "1", "1")
	port := strconv.Itoa(deviceStat(t, server.dev, "listen_port"))
	if port == "0" {
		t.Fatal("no UDP listener")
	}
	client := open(b, a, "2", port)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	check := func(src, dst net.Conn) {
		defer src.Close()
		defer dst.Close()
		src.SetDeadline(deadline)
		dst.SetDeadline(deadline)
		if _, err := src.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		var buf [4]byte
		if _, err := io.ReadFull(dst, buf[:]); err != nil || string(buf[:]) != "ping" {
			t.Fatalf("receive: %q %v", buf, err)
		}
	}
	ip := netip.MustParseAddr("10.7.0.1")
	u, err := gonet.DialUDP(server.link.s, &tcpip.FullAddress{NIC: 1, Addr: ip, Port: 5353}, nil, family(ip))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	out, err := client.DialUDP(netip.AddrPortFrom(ip, 5353))
	if err != nil {
		t.Fatal(err)
	}
	check(out, u)
	ip = netip.MustParseAddr("fd00::1")
	ln, err := gonet.ListenTCP(server.link.s, tcpip.FullAddress{NIC: 1, Addr: ip, Port: 8080}, family(ip))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	out, err = client.DialTCP(ctx, netip.AddrPortFrom(ip, 8080))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	in, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	check(out, in)
}
