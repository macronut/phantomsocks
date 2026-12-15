//go:build tunnel

package tunproxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/macronut/phantomsocks/internal/config"
)

type testLinkHarness struct {
	clientStack *stack.Stack
	clientEP    *channel.Endpoint
	tunEP       *channel.Endpoint
	tunStack    *Stack
	stop        context.CancelFunc
}

func newTestHarness(t *testing.T, cfg StackConfig) *testLinkHarness {
	t.Helper()

	const mtu = 1500
	clientEP := channel.New(256, mtu, "")
	tunEP := channel.New(256, mtu, "")

	clientStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})
	if err := clientStack.CreateNIC(1, clientEP); err != nil {
		t.Fatalf("client CreateNIC: %v", err)
	}
	if err := clientStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.MustParsePrefix("198.18.0.2/16"),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("client AddProtocolAddress v4: %v", err)
	}
	if err := clientStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: netip.MustParsePrefix("fc00::2/64"),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("client AddProtocolAddress v6: %v", err)
	}
	clientStack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})

	tunStack, err := NewStack(tunEP, cfg)
	if err != nil {
		clientStack.Close()
		clientStack.Wait()
		t.Fatalf("NewStack: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	pump := func(src, dst *channel.Endpoint) {
		for {
			pkt := src.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			proto := pkt.NetworkProtocolNumber
			pkt.DecRef()
			dst.InjectInbound(proto, stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithView(view),
			}))
		}
	}
	go pump(clientEP, tunEP)
	go pump(tunEP, clientEP)

	h := &testLinkHarness{
		clientStack: clientStack,
		clientEP:    clientEP,
		tunEP:       tunEP,
		tunStack:    tunStack,
		stop:        cancel,
	}
	t.Cleanup(func() {
		cancel()
		_ = tunStack.Close()
		clientStack.Close()
		clientStack.Wait()
	})
	return h
}

func TestStackTCPDualStack(t *testing.T) {
	gotDst := make(chan string, 2)
	h := newTestHarness(t, StackConfig{
		TCPHandler: func(conn net.Conn, dst *net.TCPAddr) {
			defer conn.Close()
			gotDst <- dst.String()
			_, _ = io.Copy(conn, conn)
		},
	})

	cases := []struct {
		name  string
		proto tcpip.NetworkProtocolNumber
		dst   tcpip.FullAddress
		want  string
	}{
		{
			name:  "IPv4",
			proto: ipv4.ProtocolNumber,
			dst:   tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 10}), Port: 8080},
			want:  "198.51.100.10:8080",
		},
		{
			name:  "IPv6",
			proto: ipv6.ProtocolNumber,
			dst:   tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom16(netip.MustParseAddr("2001:db8::10").As16()), Port: 443},
			want:  "[2001:db8::10]:443",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := gonet.DialContextTCP(ctx, h.clientStack, tc.dst, tc.proto)
			if err != nil {
				t.Fatalf("DialContextTCP(%s): %v", tc.want, err)
			}
			defer conn.Close()

			payload := []byte("hello-gvisor-tun-" + tc.name)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write: %v", err)
			}
			reply := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, reply); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if !bytes.Equal(reply, payload) {
				t.Fatalf("reply = %q, want %q", reply, payload)
			}

			select {
			case dst := <-gotDst:
				if dst != tc.want {
					t.Fatalf("captured dst = %q, want %q", dst, tc.want)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for TCPHandler destination")
			}
		})
	}
}

func TestStackUDPDualStackAndReuse(t *testing.T) {
	var dialCount atomic.Int32
	udpOutbound := &config.Outbound{
		Hints: config.Hints{UDP: config.UDPHintUDP},
	}

	h := newTestHarness(t, StackConfig{
		UDPIdleTimeout: 5 * time.Second,
		UDPTargetResolver: func(dst *net.UDPAddr) (string, *config.Outbound) {
			return dst.IP.String(), udpOutbound
		},
		UDPDialer: func(_ *config.Outbound, host string, port int, _ time.Time) (net.Conn, error) {
			dialCount.Add(1)
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				buf := make([]byte, 2048)
				for {
					n, err := c2.Read(buf)
					if err != nil {
						return
					}
					resp := append([]byte("echo:"+host+":"), buf[:n]...)
					if _, err := c2.Write(resp); err != nil {
						return
					}
				}
			}()
			return c1, nil
		},
	})

	cases := []struct {
		name  string
		proto tcpip.NetworkProtocolNumber
		dst   tcpip.FullAddress
		host  string
	}{
		{
			name:  "IPv4",
			proto: ipv4.ProtocolNumber,
			dst:   tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 20}), Port: 5353},
			host:  "198.51.100.20",
		},
		{
			name:  "IPv6",
			proto: ipv6.ProtocolNumber,
			dst:   tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom16(netip.MustParseAddr("2001:db8::20").As16()), Port: 5353},
			host:  "2001:db8::20",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := dialCount.Load()
			conn, err := gonet.DialUDP(h.clientStack, nil, &tc.dst, tc.proto)
			if err != nil {
				t.Fatalf("DialUDP: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			for _, msg := range []string{"pkt1", "pkt2"} {
				if _, err := conn.Write([]byte(msg)); err != nil {
					t.Fatalf("Write(%q): %v", msg, err)
				}
				buf := make([]byte, 256)
				n, err := conn.Read(buf)
				if err != nil {
					t.Fatalf("Read(%q): %v", msg, err)
				}
				want := "echo:" + tc.host + ":" + msg
				if string(buf[:n]) != want {
					t.Fatalf("got %q, want %q", string(buf[:n]), want)
				}
			}

			if got := dialCount.Load() - before; got != 1 {
				t.Fatalf("dialCount delta = %d, want 1 (session should be reused)", got)
			}
		})
	}
}

func TestStackUDPDisallowedDropsWithoutDial(t *testing.T) {
	var dialed atomic.Int32
	disallowed := &config.Outbound{} // no UDPHintUDP or UDPHintQUIC

	h := newTestHarness(t, StackConfig{
		UDPSetupTimeout: 500 * time.Millisecond,
		UDPIdleTimeout:  500 * time.Millisecond,
		UDPTargetResolver: func(dst *net.UDPAddr) (string, *config.Outbound) {
			return dst.IP.String(), disallowed
		},
		UDPDialer: func(_ *config.Outbound, _ string, _ int, _ time.Time) (net.Conn, error) {
			dialed.Add(1)
			c1, c2 := net.Pipe()
			go func() {
				_, _ = io.Copy(io.Discard, c2)
				_ = c2.Close()
			}()
			return c1, nil
		},
	})

	dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 30}), Port: 9999}
	conn, err := gonet.DialUDP(h.clientStack, nil, &dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("blocked")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	if dialed.Load() != 0 {
		t.Fatalf("expected 0 dials for disallowed UDP, got %d", dialed.Load())
	}
}

func TestStackVirtualDNSInterception(t *testing.T) {
	dnsAddr := netip.MustParseAddr("198.19.0.2")
	var udpProxyDialed atomic.Int32
	var tcpProxyCalled atomic.Int32

	h := newTestHarness(t, StackConfig{
		DNSAddr: dnsAddr,
		DNSUDPHandler: func(req []byte) []byte {
			return append([]byte("udp-dns:"), req...)
		},
		DNSTCPHandler: func(conn net.Conn) {
			defer conn.Close()
			buf := make([]byte, 64)
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			_, _ = conn.Write(append([]byte("tcp-dns:"), buf[:n]...))
		},
		TCPHandler: func(conn net.Conn, _ *net.TCPAddr) {
			defer conn.Close()
			tcpProxyCalled.Add(1)
		},
		UDPTargetResolver: func(dst *net.UDPAddr) (string, *config.Outbound) {
			return dst.IP.String(), &config.Outbound{Hints: config.Hints{UDP: config.UDPHintUDP}}
		},
		UDPDialer: func(_ *config.Outbound, _ string, _ int, _ time.Time) (net.Conn, error) {
			udpProxyDialed.Add(1)
			c1, _ := net.Pipe()
			return c1, nil
		},
	})

	t.Run("UDP53", func(t *testing.T) {
		dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dnsAddr.As4()), Port: 53}
		conn, err := gonet.DialUDP(h.clientStack, nil, &dst, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("DialUDP: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		if _, err := conn.Write([]byte("query1")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		buf := make([]byte, 128)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		if got, want := string(buf[:n]), "udp-dns:query1"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		if udpProxyDialed.Load() != 0 {
			t.Fatalf("expected virtual DNS UDP not to dial outbound, got %d dials", udpProxyDialed.Load())
		}
	})

	t.Run("TCP53", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dnsAddr.As4()), Port: 53}
		conn, err := gonet.DialContextTCP(ctx, h.clientStack, dst, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("DialContextTCP: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		if _, err := conn.Write([]byte("query2")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		buf := make([]byte, 128)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		if got, want := string(buf[:n]), "tcp-dns:query2"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		if tcpProxyCalled.Load() != 0 {
			t.Fatalf("expected virtual DNS TCP not to hit TCPHandler, got %d calls", tcpProxyCalled.Load())
		}
	})
}
