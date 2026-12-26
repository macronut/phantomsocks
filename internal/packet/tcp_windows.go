package packet

import (
	"context"
	"encoding/binary"
	"net"
	"syscall"
	"time"

	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/netutil"
)

const tcpStateEstablished uint8 = 1

// DialWithOption opens a TCP connection on Windows with optional keep-alive.
func DialWithOption(laddr, raddr *net.TCPAddr, ttl, mss int, tcpFastOpen, keepalive bool, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	if keepalive {
		d.Control = func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1)
			})
		}
	}

	conn, err := d.DialTCP(context.Background(), "tcp", netutil.TCPAddrPort(laddr), netutil.TCPAddrPort(raddr))
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// DialUserspace opens a TCP connection on Windows for userspace outbounds.
func DialUserspace(laddr, raddr *net.TCPAddr, ttl, mss int, tcpFastOpen, keepalive, _ bool, timeout time.Duration) (net.Conn, error) {
	return DialWithOption(laddr, raddr, ttl, mss, tcpFastOpen, keepalive, timeout)
}

// SetIPv6AutoFlowLabel is a no-op on Windows.
func SetIPv6AutoFlowLabel(conn net.Conn, enable bool) error {
	return nil
}

// GetOriginalDST decodes the original target address encoded by WinDivert redirection.
func GetOriginalDST(conn *net.TCPConn) (*net.TCPAddr, error) {
	localTCPAddr := conn.LocalAddr().(*net.TCPAddr)

	if ip4 := localTCPAddr.IP.To4(); ip4 != nil {
		if ip4[0] == 127 && ip4[1] == 255 {
			fakeIP := dns.FakeIPv4(uint32(binary.BigEndian.Uint16(ip4[2:4])))
			copy(ip4, fakeIP[:])
			localTCPAddr.IP = ip4
			remoteTCPAddr := conn.RemoteAddr().(*net.TCPAddr).IP.To4()
			localTCPAddr.Port = int(remoteTCPAddr[2])<<8 | int(remoteTCPAddr[3])
		}
	}

	return localTCPAddr, nil
}

// SendWithOption writes payload directly when oob is nil; OOB/TOS/TTL options are no-ops on Windows.
func SendWithOption(conn net.Conn, payload, oob []byte, tos, ttl int) error {
	if oob == nil {
		_, err := conn.Write(payload)
		return err
	}
	return nil
}

// SendWithFakePayload is a no-op on Windows.
func SendWithFakePayload(conn net.Conn, fakePayload, realPayload []byte, hint uint32, ttl int) error {
	return nil
}

// GetTCPState returns 0 on Windows.
func GetTCPState(conn net.Conn) (uint8, error) {
	return 0, nil
}
