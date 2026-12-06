//go:build pcap

package packet

import (
	"net"
	"time"

	"github.com/google/gopacket"
)

func sendPacket(packet gopacket.Packet) error {
	return pcapHandle.WritePacketData(packet.Data())
}

func (pcapBackend) ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	return pcapWriteEthernetPacket(connInfo, payload, hint, ttl, count)
}

func (pcapBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	timeout := time.Millisecond * time.Duration(cfg.Timeout)

	if payload != nil {
		tfoID := int(tfoSynID) % 64
		tfoPayload[tfoID] = payload
		defer func() {
			tfoPayload[tfoID] = nil
		}()
	}

	AddConn(raddr.String(), cfg.TCPHint)

	conn, err := DialWithOption(
		laddr, raddr,
		int(cfg.MaxTTL), int(cfg.MTU),
		cfg.TCPHint&TCPHintTFO != 0, cfg.TCPHint&TCPHintKeepAlive != 0,
		timeout,
	)
	if err != nil {
		DelConn(raddr.String())
		return nil, nil, err
	}

	connInfo := waitForPcapConnInfo(raddr, conn.LocalAddr().(*net.TCPAddr))
	return conn, connInfo, nil
}
