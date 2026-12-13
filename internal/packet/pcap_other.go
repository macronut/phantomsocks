//go:build !linux && pcap

package packet

import (
	"log/slog"

	"github.com/google/gopacket"
)

func sendPcapDuplicateSYN(_ bool, frame []byte, _ gopacket.NetworkLayer, _ []byte, writeFrame func([]byte) error) {
	if writeFrame == nil {
		return
	}
	if err := writeFrame(frame); err != nil {
		slog.Debug("pcap synx2 resend failed", "err", err)
	}
}

func (pcapBackend) ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	return pcapWriteEthernetPacket(connInfo, payload, hint, ttl, count)
}
