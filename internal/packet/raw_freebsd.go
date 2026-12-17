//go:build freebsd && rawsocket && !bpf

package packet

import (
	"errors"
	"net"
	"syscall"
	"unsafe"

	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

const freebsdTCPInfoMinSize = 116 // offsetof(tcpi_rcv_nxt) + sizeof(uint32)

// freebsdTCPInfo matches struct tcp_info in FreeBSD <netinet/tcp.h>.
type freebsdTCPInfo struct {
	State         uint8
	CaState       uint8
	Retransmits   uint8
	Probes        uint8
	Backoff       uint8
	Options       uint8
	Wscale        uint8 // tcpi_snd_wscale:4 | tcpi_rcv_wscale:4 (little-endian)
	_             uint8
	Rto           uint32
	Ato           uint32
	SndMSS        uint32
	RcvMSS        uint32
	Unacked       uint32
	Sacked        uint32
	Lost          uint32
	Retrans       uint32
	Fackets       uint32
	LastDataSent  uint32
	LastAckSent   uint32
	LastDataRecv  uint32
	LastAckRecv   uint32
	PMTU          uint32
	RcvSsthresh   uint32
	RTT           uint32
	RTTVar        uint32
	SndSsthresh   uint32
	SndCwnd       uint32
	AdvMSS        uint32
	Reordering    uint32
	RcvRTT        uint32
	RcvSpace      uint32
	SndWnd        uint32
	SndBwnd       uint32
	SndNxt        uint32
	RcvNxt        uint32
	ToeTid        uint32
	SndRexmitPack uint32
	RcvOOOPack    uint32
	SndZeroWin    uint32
	Pad           [26]uint32
}

func getsockoptFreeBSDTCPInfo(fd int) (freebsdTCPInfo, error) {
	var info freebsdTCPInfo
	size := uint32(unsafe.Sizeof(info))
	_, _, errno := unix.Syscall6(
		unix.SYS_GETSOCKOPT,
		uintptr(fd),
		uintptr(unix.IPPROTO_TCP),
		uintptr(unix.TCP_INFO),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Pointer(&size)),
		0,
	)
	if errno != 0 {
		return freebsdTCPInfo{}, errno
	}
	if size < freebsdTCPInfoMinSize {
		return freebsdTCPInfo{}, errors.New("short FreeBSD TCP_INFO result")
	}
	return info, nil
}

func (rawBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	return dialRawConnInfo(laddr, raddr, cfg, func(conn net.Conn, _, _ *net.TCPAddr) (uint32, uint32, uint16, []layers.TCPOption, error) {
		sc, ok := conn.(syscall.Conn)
		if !ok {
			return 0, 0, 0, nil, errors.New("TCP connection does not support SyscallConn")
		}
		rawConn, err := sc.SyscallConn()
		if err != nil {
			return 0, 0, 0, nil, err
		}

		var (
			info    freebsdTCPInfo
			sockErr error
		)
		if err = rawConn.Control(func(rawFD uintptr) {
			info, sockErr = getsockoptFreeBSDTCPInfo(int(rawFD))
		}); err != nil {
			return 0, 0, 0, nil, err
		}
		if sockErr != nil {
			return 0, 0, 0, nil, sockErr
		}

		return info.SndNxt - 1, info.RcvNxt, scaledTCPWindow(info.RcvSpace, info.Wscale>>4), nil, nil
	})
}
