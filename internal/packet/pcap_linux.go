//go:build linux && pcap

package packet

import (
	"log/slog"

	"github.com/google/gopacket"
)

func sendPcapDuplicateSYN(isEthernet bool, frame []byte, ipLayer gopacket.NetworkLayer, rawTCP []byte, writeFrame func([]byte) error) {
	var err error
	if isEthernet && writeFrame != nil {
		err = writeFrame(frame)
	} else {
		err = sendRawTCPBytes(ipLayer, rawTCP, false, 0, 1)
	}
	if err != nil {
		slog.Debug("pcap synx2 resend failed", "err", err)
	}
}

func (pcapBackend) ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	if shouldSkipIPv6OnlyFake(connInfo.IP, hint) {
		return nil
	}
	if connInfo.Link != nil && connInfo.sendLink != nil {
		return pcapWriteEthernetPacket(connInfo, payload, hint, ttl, count)
	}

	tcpLayer := buildModifiedTCP(connInfo, hint, len(connInfo.TCP.Options) > 0)
	payload, options := applyTCPHints(tcpLayer, payload, hint)
	var randFlow uint32
	if hint&TCPHintRandFlow != 0 {
		randFlow = connInfo.nextRandFlowLabel()
	}
	return sendRawIPTCPWithFlow(connInfo.IP, tcpLayer, payload, hint, ttl, randFlow, options, count)
}
