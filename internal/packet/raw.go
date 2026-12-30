//go:build ((linux || darwin || freebsd) && rawsocket) || ((linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf)

package packet

import (
	"net"

	"github.com/google/gopacket/layers"
)

type rawBackend struct {
	baseBackend
}

var defaultBackend Backend = rawBackend{}

func (rawBackend) Hints() map[string]Hints { return rawHintMap }
func (rawBackend) SupportsInjection() bool { return true }

func (rawBackend) ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	if shouldSkipIPv6OnlyFake(connInfo.IP, hint) {
		return nil
	}
	tcpLayer := buildModifiedTCP(connInfo, hint, len(connInfo.TCP.Options) > 0)
	payload, options := applyTCPHints(tcpLayer, payload, hint)
	var randFlow uint32
	if hint&TCPHintRandFlow != 0 {
		randFlow = connInfo.nextRandFlowLabel()
	}
	if connInfo.sendLink != nil {
		var link *layers.Ethernet
		if l, ok := connInfo.Link.(*layers.Ethernet); ok {
			link = l
		}
		outgoing := serializePacketLayersWithFlow(link, connInfo.IP, tcpLayer, payload, hint, ttl, randFlow, options)
		var linkErr error
		for range count {
			if linkErr = connInfo.sendLink(outgoing); linkErr != nil {
				break
			}
		}
		if linkErr == nil {
			return nil
		}
	}
	return sendRawIPTCPWithFlow(connInfo.IP, tcpLayer, payload, hint, ttl, randFlow, options, count)
}

func (rawBackend) SendUDPPacket(laddr, raddr *net.UDPAddr, payload []byte, ttl uint8) error {
	return sendRawIPUDP(laddr, raddr, payload, ttl)
}
