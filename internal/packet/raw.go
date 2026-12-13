//go:build (linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && rawsocket

package packet

import "net"

type rawBackend struct {
	baseBackend
}

var defaultBackend Backend = rawBackend{}

func (rawBackend) Name() string            { return "rawsocket" }
func (rawBackend) Hints() map[string]Hints { return rawHintMap }
func (rawBackend) SupportsInjection() bool { return true }

func (rawBackend) ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	tcpLayer := buildModifiedTCP(connInfo, hint, len(connInfo.TCP.Options) > 0)
	payload, options := applyTCPHints(tcpLayer, payload, hint)
	return sendRawIPTCP(connInfo.IP, tcpLayer, payload, hint, ttl, options, count)
}

func (rawBackend) SendUDPPacket(laddr, raddr *net.UDPAddr, payload []byte, ttl uint8) error {
	return sendRawIPUDP(laddr, raddr, payload, ttl)
}
