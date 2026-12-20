//go:build wireguard

package wireguard

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/macronut/phantomsocks/internal/packet"
	"golang.zx2c4.com/wireguard/conn"
)

// A single WireGuard peer maps to one connected datagram session. Preserve
// domain names for SOCKS5 and CONNECT-UDP instead of resolving them locally.
func newOuterBind(address string, dial DialUDP, initOpts packet.UDPOptions) (*outerBind, netip.AddrPort, error) {
	host, p, err := net.SplitHostPort(address)
	if err != nil || host == "" || dial == nil {
		return nil, netip.AddrPort{}, errors.New("invalid WireGuard outer endpoint")
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil || port == 0 {
		return nil, netip.AddrPort{}, errors.New("invalid WireGuard peer port")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// A stable identifier for WireGuard's endpoint API only. Never dial it.
		ip = netip.MustParseAddr("127.0.0.1")
	} else if ip.IsUnspecified() || ip.Zone() != "" {
		return nil, netip.AddrPort{}, errors.New("invalid WireGuard peer address")
	}
	peer := netip.AddrPortFrom(ip, uint16(port))
	return &outerBind{
		peer:     peer,
		dial:     func() (net.Conn, error) { return dial(host, int(port)) },
		initOpts: initOpts,
	}, peer, nil
}

type outerBind struct {
	bindDefaults
	peer     netip.AddrPort
	dial     func() (net.Conn, error)
	initOpts packet.UDPOptions
	mu       sync.Mutex
	session  *outerSession
}

type outerSession struct {
	send    sync.Mutex
	mu      sync.Mutex
	current *datagrams
	ready   chan struct{}
	done    chan struct{}
}

type datagrams struct{ net.Conn }

func (b *outerBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.session != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if port != 0 {
		return nil, 0, errors.New("outer UDP session cannot bind a fixed port")
	}
	s := &outerSession{ready: make(chan struct{}, 1), done: make(chan struct{})}
	b.session = s
	recv := func(buf [][]byte, sizes []int, peers []conn.Endpoint) (int, error) {
		for {
			s.mu.Lock()
			c := s.current
			s.mu.Unlock()
			if c == nil {
				select {
				case <-s.done:
					return 0, net.ErrClosed
				case <-s.ready:
					continue
				}
			}
			n, err := c.Read(buf[0])
			if err != nil {
				s.drop(c)
				continue
			}
			sizes[0] = n
			peers[0] = &conn.StdNetEndpoint{AddrPort: b.peer}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recv}, 0, nil
}

// A delayed error from an old reader must not close a replacement session.
func (s *outerSession) drop(c *datagrams) {
	s.mu.Lock()
	if c == nil || s.current != c {
		s.mu.Unlock()
		return
	}
	s.current = nil
	s.mu.Unlock()
	c.Close()
}

func (b *outerBind) Close() error {
	b.mu.Lock()
	s := b.session
	b.session = nil
	b.mu.Unlock()
	if s != nil {
		s.mu.Lock()
		close(s.done)
		c := s.current
		s.mu.Unlock()
		s.drop(c)
	}
	return nil
}

func (b *outerBind) Send(buf [][]byte, peer conn.Endpoint) error {
	dst, ok := peer.(*conn.StdNetEndpoint)
	if !ok || dst.AddrPort != b.peer {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	s := b.session
	b.mu.Unlock()
	if s == nil {
		return net.ErrClosed
	}
	s.send.Lock()
	defer s.send.Unlock()
	s.mu.Lock()
	c := s.current
	s.mu.Unlock()
	if c == nil {
		select {
		case <-s.done:
			return net.ErrClosed
		default:
		}
		socket, err := b.dial()
		if err != nil {
			return err
		}
		c = &datagrams{socket}
		s.mu.Lock()
		select {
		case <-s.done:
			s.mu.Unlock()
			c.Close()
			return net.ErrClosed
		default:
			s.current = c
		}
		s.mu.Unlock()
		select {
		case s.ready <- struct{}{}:
		default:
		}
	}
	for _, p := range buf {
		if b.initOpts.Enabled() && isWGInitiation(p) {
			_ = packet.SendUDPInitPackets(func(d []byte) error {
				n, err := c.Write(d)
				if err == nil && n != len(d) {
					return io.ErrShortWrite
				}
				return err
			}, b.initOpts)
		}
		n, err := c.Write(p)
		if err == nil && n != len(p) {
			err = io.ErrShortWrite
		}
		if err != nil {
			s.drop(c)
			return err
		}
	}
	return nil
}
