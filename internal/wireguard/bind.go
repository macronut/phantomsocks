//go:build wireguard

package wireguard

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/macronut/phantomsocks/internal/packet"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	wgMessageInitiationType = 1
	wgMessageInitiationSize = 148
)

func isWGInitiation(p []byte) bool {
	return len(p) == wgMessageInitiationSize && binary.LittleEndian.Uint32(p[:4]) == wgMessageInitiationType
}

// addressBind honors a specific listen IP. The standard WireGuard bind always
// opens wildcard sockets, so it is only used for ":port" listeners.
// When initOpts.Enabled() is true, decoy UDP packets are sent before each
// WireGuard Handshake Initiation.
type addressBind struct {
	bindDefaults
	ip       netip.Addr
	initOpts packet.UDPOptions
	socket   atomic.Pointer[net.UDPConn]
	sendMu   sync.RWMutex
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
	var lastAP netip.AddrPort
	var lastEp *conn.StdNetEndpoint
	recv := func(buf [][]byte, sizes []int, peers []conn.Endpoint) (int, error) {
		n, ap, err := c.ReadFromUDPAddrPort(buf[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		if lastEp == nil || ap != lastAP {
			lastAP = ap
			lastEp = &conn.StdNetEndpoint{AddrPort: ap}
		}
		peers[0] = lastEp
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
	useTTLGuard := b.initOpts.Enabled() && b.initOpts.Hints&packet.UDPHintTTL != 0 && b.initOpts.FakeTTL > 0
	for _, p := range buf {
		if b.initOpts.Enabled() && isWGInitiation(p) {
			if useTTLGuard {
				b.sendMu.Lock()
				_ = packet.SendUDPInitPacketsTo(c, net.UDPAddrFromAddrPort(dst.AddrPort), b.initOpts)
				b.sendMu.Unlock()
			} else {
				_ = packet.SendUDPInitPacketsTo(c, net.UDPAddrFromAddrPort(dst.AddrPort), b.initOpts)
			}
		}
		if useTTLGuard {
			b.sendMu.RLock()
			_, err := c.WriteToUDPAddrPort(p, dst.AddrPort)
			b.sendMu.RUnlock()
			if err != nil {
				return err
			}
		} else if _, err := c.WriteToUDPAddrPort(p, dst.AddrPort); err != nil {
			return err
		}
	}
	return nil
}
