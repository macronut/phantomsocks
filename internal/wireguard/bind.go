//go:build wireguard

package wireguard

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
)

// addressBind honors a specific listen IP. The standard WireGuard bind always
// opens wildcard sockets, so it is only used for ":port" listeners.
type addressBind struct {
	bindDefaults
	ip     netip.Addr
	socket atomic.Pointer[net.UDPConn]
}

func (b *addressBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	network := "udp4"
	if b.ip.Is6() {
		network = "udp6"
	}
	c, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(b.ip, port)))
	if err != nil {
		return nil, 0, err
	}
	if !b.socket.CompareAndSwap(nil, c) {
		c.Close()
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	recv := func(buf [][]byte, sizes []int, peers []conn.Endpoint) (int, error) {
		n, ap, err := c.ReadFromUDPAddrPort(buf[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		peers[0] = &conn.StdNetEndpoint{AddrPort: ap}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}
func (b *addressBind) Close() error {
	if c := b.socket.Swap(nil); c != nil {
		return c.Close()
	}
	return nil
}

type bindDefaults struct{}

func (bindDefaults) BatchSize() int { return 1 }
func (bindDefaults) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.New("unsupported socket mark")
	}
	return nil
}
func (bindDefaults) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: ap}, nil
}
func (b *addressBind) Send(buf [][]byte, peer conn.Endpoint) error {
	c := b.socket.Load()
	if c == nil {
		return net.ErrClosed
	}
	dst, ok := peer.(*conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	for _, p := range buf {
		if _, err := c.WriteToUDPAddrPort(p, dst.AddrPort); err != nil {
			return err
		}
	}
	return nil
}
