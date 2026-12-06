//go:build !linux && !windows

package packet

import (
	"context"
	"net"
	"time"

	"github.com/macronut/phantomsocks/internal/netutil"
)

// DialWithOption opens a TCP connection with optional local address and timeout.
func DialWithOption(laddr, raddr *net.TCPAddr, ttl, mss int, tcpFastOpen, keepalive bool, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialTCP(context.Background(), "tcp", netutil.TCPAddrPort(laddr), netutil.TCPAddrPort(raddr))
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// GetOriginalDST returns the local TCP address of conn on non-Linux/non-Windows platforms.
func GetOriginalDST(conn *net.TCPConn) (*net.TCPAddr, error) {
	file, err := conn.File()
	if err != nil {
		return nil, err
	}
	defer file.Close()

	localAddr := conn.LocalAddr()
	localTCPAddr, err := net.ResolveTCPAddr(localAddr.Network(), localAddr.String())
	if err != nil {
		return nil, err
	}

	return localTCPAddr, err
}

// SendWithOption writes payload directly when oob is nil; OOB/TOS/TTL options are no-ops on non-Linux platforms.
func SendWithOption(conn net.Conn, payload, oob []byte, tos, ttl int) error {
	if oob == nil {
		_, err := conn.Write(payload)
		return err
	}
	return nil
}

// SendWithFakePayload is a no-op on platforms without Linux splice support.
func SendWithFakePayload(conn net.Conn, fakePayload, realPayload []byte, hint uint32, ttl int) error {
	return nil
}

// GetTCPState returns 0 on platforms without Linux TCP_INFO inspection.
func GetTCPState(conn net.Conn) (uint8, error) {
	return 0, nil
}
