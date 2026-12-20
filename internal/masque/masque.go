package masque

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/macronut/phantomsocks/internal/quic"
	"github.com/macronut/phantomsocks/internal/tunnel"
)

// ErrConnectIPNotEnabled is returned when the binary was built without -tags masque.
var ErrConnectIPNotEnabled = errors.New("connect-ip tunnel support requires building with -tags masque")

// ErrConnectIPHTTP3NotEnabled is returned when HTTP/3 CONNECT-IP is explicitly requested without -tags quicgo.
var ErrConnectIPHTTP3NotEnabled = errors.New("connect-ip over HTTP/3 requires building with -tags \"masque quicgo\"")

// PacketConnOpener resolves host:port and opens a UDP PacketConn for an outer QUIC connection.
type PacketConnOpener func(ctx context.Context, host string, port int, device string, quicOpts quic.WriteOptions, quicFrag bool) (net.PacketConn, *net.UDPAddr, error)

// OuterTCPConfig carries outer TCP/TLS transport parameters for HTTP/2 CONNECT-IP.
type OuterTCPConfig struct {
	Device  string
	MTU     uint16
	TTL     byte
	MaxTTL  byte
	Timeout uint16
	TCPHint uint32
	TLSHint uint32
}

// StreamConnOpener resolves host:port and opens an outer TCP/stream connection for
// an HTTP/2 CONNECT-IP tunnel. The returned net.Conn may defer dialing until the
// first TLS ClientHello write so outbound TCP/TLS hints can be applied.
type StreamConnOpener func(ctx context.Context, host string, port int, opts OuterTCPConfig) (net.Conn, error)

// DefaultPacketConnOpener is optionally registered by internal/resolver to resolve
// CONNECT-IP proxy endpoints through phantomsocks profiles, DNS cache, and QUIC options.
var DefaultPacketConnOpener PacketConnOpener

// DefaultStreamConnOpener is optionally registered by internal/resolver to resolve
// HTTP/2 CONNECT-IP proxy endpoints through phantomsocks profiles, DNS cache, and TCP/TLS hints.
var DefaultStreamConnOpener StreamConnOpener

// ConnectIPConfig describes an RFC 9484 CONNECT-IP over HTTP/3 or HTTP/2 tunnel outbound.
type ConnectIPConfig struct {
	Name           string
	Address        string
	SNI            string
	Device         string
	MTU            int
	Authorization  string
	PublicKey      string
	PrivateKey     string
	Insecure       bool
	HTTP2          bool
	HTTP3          bool
	IPv4           bool
	IPv6           bool
	KeepAlive      bool
	Timeout        time.Duration
	QUICOptions    quic.WriteOptions
	QUICFragment   bool
	OuterTCP       OuterTCPConfig
	OpenPacketConn PacketConnOpener
	OpenStreamConn StreamConnOpener
	Settings       *tunnel.Settings
}
