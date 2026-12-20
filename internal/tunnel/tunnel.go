package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/macronut/phantomsocks/internal/packet"
)

const (
	// Protocol6in4 selects a static point-to-point IPv6-over-IPv4 (RFC 4213) tunnel.
	Protocol6in4 = "6in4"
	// Protocol6to4 selects an automatic 6to4 (RFC 3056, 2002::/16) tunnel.
	Protocol6to4 = "6to4"
)

var (
	// ErrNotEnabled is returned when the binary was built without -tags tunnel.
	ErrNotEnabled = errors.New("6in4/6to4 tunnel support requires building with -tags tunnel")
	// ErrUnsupportedBackend is returned when the active packet backend cannot carry Protocol 41 (e.g. user build).
	ErrUnsupportedBackend = errors.New("6in4/6to4 tunnel requires pcap, rawsocket, bpf (Unix), or windivert (Windows) backend")
	// ErrNotReady is returned when the tunnel interface does not currently have a usable IPv4 address.
	ErrNotReady = errors.New("tunnel is not ready (waiting for interface IPv4 address)")
)

// Peer authorizes a WireGuard client and its inner host addresses.
type Peer struct {
	IP4Addr      string `json:"ip4addr,omitempty"`
	IP6Addr      string `json:"ip6addr,omitempty"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key,omitempty"`
}

// Settings holds tunnel-specific configuration nested under a config's "tunnel" object.
// IP4Addr/IP6Addr configure static/requested tunnel addresses; URI configures optional
// CONNECT-IP request URI override; Peers/PresharedKey/Keepalive configure WireGuard;
// TunnelID, Username, UpdateKey/Password, and Interval configure automatic Hurricane
// Electric Tunnelbroker IPv4 endpoint updates (6in4 only).
type Settings struct {
	Peers        []Peer `json:"peers,omitempty"`
	PresharedKey string `json:"preshared_key,omitempty"`
	Keepalive    int    `json:"keepalive,omitempty"`

	IP4Addr   string `json:"ip4addr,omitempty"`
	IP6Addr   string `json:"ip6addr,omitempty"`
	URI       string `json:"uri,omitempty"`
	TunnelID  string `json:"tunnel_id,omitempty"`
	Username  string `json:"username,omitempty"`
	UpdateKey string `json:"update_key,omitempty"`
	Password  string `json:"password,omitempty"`
	Interval  int    `json:"interval,omitempty"`
}

// Config describes an outbound tunnel (6in4, 6to4, or WireGuard).
type Config struct {
	Name       string
	Protocol   string
	Device     string
	Peer       string
	MTU        int
	PublicKey  string
	PrivateKey string
	Settings   *Settings
	Hints      packet.Hints
	TTL        int
	RestoreTTL int
	SNI        string
}

// Endpoint is an active userspace IPv6 tunnel endpoint used by outbound dialers.
type Endpoint interface {
	DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	DialTCPWithSender(ctx context.Context, addr netip.AddrPort, cfg packet.DialConfig) (net.Conn, packet.PacketSender, error)
	DialTCPFastOpen(ctx context.Context, addr netip.AddrPort, cfg packet.DialConfig, payload []byte) (net.Conn, int, packet.PacketSender, error)
	DialUDP(addr netip.AddrPort) (net.Conn, error)
	LocalAddr() netip.Addr
	Close() error
}

// PacketLink exchanges complete outer IPv4 Protocol 41 datagrams.
// One reader and one serialized writer may run concurrently.
// WritePacket must not retain buffers; Close must unblock pending I/O.
type PacketLink interface {
	ReadPacket([]byte) (int, error)
	WritePacket([]byte) error
	Close() error
}

// DeliveryError wraps a non-fatal per-packet routing or neighbor resolution failure.
type DeliveryError struct {
	Err error
}

func (e *DeliveryError) Error() string { return e.Err.Error() }
func (e *DeliveryError) Unwrap() error { return e.Err }
