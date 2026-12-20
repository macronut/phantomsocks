//go:build wireguard

package wireguard

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/macronut/phantomsocks/internal/tunnel"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// StackFactory connects a decrypted IP link to the host's forwarding stack.
type StackFactory interface {
	Attach(stack.LinkEndpoint) (io.Closer, error)
}

type Server struct {
	dev   *device.Device
	stack io.Closer
	once  sync.Once
}

func (s *Server) Close() error {
	s.once.Do(func() { s.dev.Close(); s.stack.Close() })
	return nil
}

func inboundConfig(privateKey string, t *tunnel.Settings, port uint16, mtu int) (*deviceConfig, error) {
	if t == nil || len(t.Peers) == 0 {
		return nil, errors.New("wireguard requires tunnel.peers")
	}
	u, err := newDeviceConfig(privateKey)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(u, "listen_port=%d\n", port)
	keys := make(map[string]bool)
	ips := make(map[netip.Addr]bool)
	for i, p := range t.Peers {
		id, err := u.addPeer(p.PublicKey, p.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("peer %d: %w", i, err)
		}
		if keys[id] {
			return nil, fmt.Errorf("peer %d: duplicate public_key", i)
		}
		keys[id] = true
		hosts, err := addresses(p.IP4Addr, p.IP6Addr, mtu, true)
		if err != nil {
			return nil, fmt.Errorf("peer %d: %w", i, err)
		}
		for _, ip := range hosts {
			if ips[ip] {
				return nil, fmt.Errorf("peer %d: duplicate tunnel address", i)
			}
			ips[ip] = true
			// Authenticate the inner source and select the return peer.
			fmt.Fprintf(u, "allowed_ip=%s\n", netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return u, nil
}

func Listen(listen string, mtu int, privateKey string, settings *tunnel.Settings, factory StackFactory) (*Server, error) {
	mtu, err := normalizeMTU(mtu)
	if err != nil {
		return nil, err
	}
	host, p, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return nil, err
	}
	var bind conn.Bind
	if host == "" {
		bind = conn.NewDefaultBind()
	} else {
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return nil, err
		}
		bind = &addressBind{ip: ip.Unmap()}
	}

	u, err := inboundConfig(privateKey, settings, uint16(port), mtu)
	if err != nil {
		return nil, err
	}
	nic := newLink(mtu)
	st, err := factory.Attach(nic.ep)
	if err != nil {
		nic.Close()
		return nil, err
	}
	d, err := u.start(nic, bind)
	if err != nil {
		st.Close()
		return nil, err
	}
	return &Server{dev: d, stack: st}, nil
}
