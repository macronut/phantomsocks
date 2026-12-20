//go:build !wireguard

package wireguard

import (
	"errors"

	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/tunnel"
)

func Hints() map[string]packet.Hints { return packet.ProxyDeviceHints() }

func NewOutbound(tunnel.Config) (tunnel.Endpoint, error) {
	return nil, errDisabled
}
func NewOutboundVia(tunnel.Config, DialUDP) (tunnel.Endpoint, error) { return nil, errDisabled }

var errDisabled = errors.New("wireguard requires -tags wireguard")

type Server struct{}

func (*Server) Close() error                                             { return nil }
func Listen(string, int, string, *tunnel.Settings, any) (*Server, error) { return nil, errDisabled }
