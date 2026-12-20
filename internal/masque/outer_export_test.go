//go:build masque && quicgo && wireguard

package masque

import (
	"net"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// ServeTestUDP attaches the existing in-memory HTTP/3 peer before the first dial.
func ServeTestUDP(t *testing.T, client *ConnectIPEndpoint) net.PacketConn {
	ts := startTestConnectIPServer(t, nil)
	client.openPacketConn = ts.openPacketConn
	pc, err := gonet.DialUDP(ts.peerStack, &tcpip.FullAddress{NIC: connectIPNICID, Addr: ts.peerIP4, Port: 51820}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	return pc
}
