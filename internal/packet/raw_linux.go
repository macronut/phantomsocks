//go:build linux && rawsocket

package packet

import (
	"errors"
	"net"

	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

const (
	linuxTCPRecvQueue = 1
	linuxTCPSendQueue = 2
)

func init() {
	rawHintMap["rand-flow"] = allHints["rand-flow"]
}

func linuxDisableTCPRepair(fd int) {
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF_NO_WP); errors.Is(err, unix.EINVAL) {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF)
	}
}

func (rawBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	return dialRawConnInfo(laddr, raddr, cfg, func(conn net.Conn, _, _ *net.TCPAddr) (uint32, uint32, uint16, []layers.TCPOption, error) {
		rawConn, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			return 0, 0, 0, nil, err
		}

		var (
			seq     uint32
			ack     uint32
			opts    []layers.TCPOption
			sockErr error
		)
		if err = rawConn.Control(func(rawFD uintptr) {
			fd := int(rawFD)

			timestamp, _ := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_TIMESTAMP)
			opts = []layers.TCPOption{
				makeStaleTimestampOption(uint32(timestamp), 0),
			}

			if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_ON); sockErr != nil {
				return
			}
			defer linuxDisableTCPRepair(fd)

			if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, linuxTCPSendQueue); sockErr != nil {
				return
			}

			var rawSeq int
			if rawSeq, sockErr = unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ); sockErr != nil {
				return
			}
			seq = uint32(rawSeq) - 1

			if sockErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, linuxTCPRecvQueue); sockErr != nil {
				return
			}

			var rawAck int
			if rawAck, sockErr = unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ); sockErr != nil {
				return
			}
			ack = uint32(rawAck)
		}); err != nil {
			return 0, 0, 0, nil, err
		}
		if sockErr != nil {
			return 0, 0, 0, nil, sockErr
		}

		return seq, ack, defaultTCPWindow, opts, nil
	})
}
