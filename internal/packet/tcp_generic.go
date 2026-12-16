//go:build unix && !linux && !darwin

package packet

import (
	"net"
	"time"
)

const tcpStateEstablished uint8 = 1

// DialWithOption opens a TCP connection with optional local address, MSS, TTL, keep-alive, and timeout.
func DialWithOption(laddr, raddr *net.TCPAddr, ttl, mss int, tcpFastOpen, keepalive bool, timeout time.Duration) (net.Conn, error) {
	return dialUnixWithOption(laddr, raddr, ttl, mss, keepalive, timeout, nil)
}

// GetOriginalDST returns the local TCP address of conn on non-Linux/non-Windows platforms.
func GetOriginalDST(conn *net.TCPConn) (*net.TCPAddr, error) {
	localAddr := conn.LocalAddr()
	localTCPAddr, err := net.ResolveTCPAddr(localAddr.Network(), localAddr.String())
	if err != nil {
		return nil, err
	}

	return localTCPAddr, nil
}

// SendWithFakePayload is a no-op on platforms without Linux splice support.
func SendWithFakePayload(conn net.Conn, fakePayload, realPayload []byte, hint uint32, ttl int) error {
	return nil
}

// GetTCPState returns 0 on platforms without Linux TCP_INFO inspection.
func GetTCPState(conn net.Conn) (uint8, error) {
	return 0, nil
}
