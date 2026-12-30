package tunproxy

import (
	"net"
	"net/netip"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/masque"
)

func (cfg StackConfig) OpenBridge(mtu int, send func([]byte, int)) (masque.Bridge, error) {
	return NewPacketBridge(mtu, cfg, send)
}

// StackConfig customizes forwarding callbacks and resource limits for Stack.
// Zero values select production defaults wired into internal/proxy.
type StackConfig struct {
	TCPHandler        func(conn net.Conn, dst *net.TCPAddr)
	UDPTargetResolver func(dst *net.UDPAddr) (string, *config.Outbound)
	UDPDialer         func(outbound *config.Outbound, host string, port int, deadline time.Time) (net.Conn, error)
	// DNSAddr, when valid, intercepts UDP/TCP traffic to DNSAddr:53 directly in
	// userspace (e.g. Android VpnService virtual DNS server) without dialing out.
	DNSAddr           netip.Addr
	DNSUDPHandler     func(request []byte) []byte
	DNSTCPHandler     func(conn net.Conn)
	UDPIdleTimeout    time.Duration
	UDPSetupTimeout   time.Duration
	UDPMaxSessions    int
	UDPMaxDialWorkers int
	TCPBufMax         int
	BridgeQueueSize   int
}
