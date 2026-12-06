package packet

import (
	"context"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/netutil"
)

var (
	tfoCookies sync.Map
	tfoPayload [64][]byte
	tfoSynID   uint8
)

// DialWithOption opens a TCP connection on Windows with optional TFO TTL tagging and keep-alive.
func DialWithOption(laddr, raddr *net.TCPAddr, ttl, mss int, tcpFastOpen, keepalive bool, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	if tcpFastOpen || keepalive {
		d.Control = func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				f := syscall.Handle(fd)
				if tcpFastOpen {
					if raddr.IP.To4() == nil {
						syscall.SetsockoptInt(f, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, int(tfoSynID)|64)
					} else {
						syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_TTL, int(tfoSynID)|64)
					}
					tfoSynID++
				}
				if keepalive {
					syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1)
				}
			})
		}
	}

	conn, err := d.DialTCP(context.Background(), "tcp", netutil.TCPAddrPort(laddr), netutil.TCPAddrPort(raddr))
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// GetOriginalDST decodes the original target address encoded by WinDivert redirection.
func GetOriginalDST(conn *net.TCPConn) (*net.TCPAddr, error) {
	localTCPAddr := conn.LocalAddr().(*net.TCPAddr)

	if ip4 := localTCPAddr.IP.To4(); ip4 != nil {
		if ip4[0] == 127 && ip4[1] == 255 {
			ip4[0] = dns.VirtualAddrPrefix
			ip4[1] = 0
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
