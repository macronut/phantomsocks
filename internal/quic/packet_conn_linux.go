//go:build linux

package quic

import (
	"encoding/binary"
	"syscall"
	"unsafe"
)

const (
	solUDP     = syscall.IPPROTO_UDP
	udpSegment = 103 // linux/udp.h UDP_SEGMENT
	udpGRO     = 104 // linux/udp.h UDP_GRO
)

func parseUDPCmsgSize(oob []byte, cmsgType int32) int {
	if len(oob) == 0 {
		return 0
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, msg := range msgs {
		if msg.Header.Level != solUDP || msg.Header.Type != cmsgType {
			continue
		}
		switch len(msg.Data) {
		case 2:
			return int(binary.NativeEndian.Uint16(msg.Data))
		case 4:
			return int(binary.NativeEndian.Uint32(msg.Data))
		}
	}
	return 0
}

func parseUDPSegmentSize(oob []byte) int {
	return parseUDPCmsgSize(oob, udpSegment)
}

func parseUDPGROReceiveSize(oob []byte) int {
	return parseUDPCmsgSize(oob, udpGRO)
}

func stripUDPGRO(oob []byte) []byte {
	if len(oob) == 0 {
		return nil
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return oob
	}
	hasGRO := false
	for _, msg := range msgs {
		if msg.Header.Level == solUDP && msg.Header.Type == udpGRO {
			hasGRO = true
			break
		}
	}
	if !hasGRO {
		return oob
	}
	out := make([]byte, 0, len(oob))
	for _, msg := range msgs {
		if msg.Header.Level == solUDP && msg.Header.Type == udpGRO {
			continue
		}
		space := syscall.CmsgSpace(len(msg.Data))
		start := len(out)
		out = append(out, make([]byte, space)...)
		hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&out[start]))
		hdr.Level = msg.Header.Level
		hdr.Type = msg.Header.Type
		hdr.SetLen(syscall.CmsgLen(len(msg.Data)))
		copy(out[start+syscall.CmsgLen(0):], msg.Data)
	}
	return out
}
