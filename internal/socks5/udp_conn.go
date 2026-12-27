package socks5

import (
	"encoding/binary"
	"net"
	"sync"

	"github.com/macronut/phantomsocks/internal/netutil"
)

// UDPConn wraps the relay socket of a SOCKS5 UDP association, adding the
// request header to every datagram sent and stripping it from every reply.
type UDPConn struct {
	net.Conn
	tcpConn net.Conn
	header  []byte
	mutex   sync.Mutex
}

// NewUDPConn constructs a SOCKS5 UDP encapsulation wrapper around conn and its TCP control socket.
func NewUDPConn(conn, tcpConn net.Conn, host string, port int) *UDPConn {
	var header []byte
	ip := net.ParseIP(host)
	if ip4 := ip.To4(); ip4 != nil {
		header = make([]byte, 10)
		header[3] = 0x01
		copy(header[4:8], ip4)
		binary.BigEndian.PutUint16(header[8:10], uint16(port))
	} else if ip != nil {
		header = make([]byte, 22)
		header[3] = 0x04
		copy(header[4:20], ip.To16())
		binary.BigEndian.PutUint16(header[20:22], uint16(port))
	} else {
		hostLen := len(host)
		header = make([]byte, 7+hostLen)
		header[3] = 0x03
		header[4] = byte(hostLen)
		copy(header[5:], host)
		binary.BigEndian.PutUint16(header[5+hostLen:], uint16(port))
	}

	return &UDPConn{
		Conn:    conn,
		tcpConn: tcpConn,
		header:  header,
	}
}

// HeaderLen returns the length of the encapsulation header prepended to writes.
func (conn *UDPConn) HeaderLen() int {
	return len(conn.header)
}

// UDPHeaderLen returns the SOCKS5 UDP header length at the start of data, or 0 if invalid.
func UDPHeaderLen(data []byte) int {
	if len(data) < 4 || data[0] != 0 || data[1] != 0 {
		return 0
	}

	hdrLen := 0
	switch data[3] {
	case 0x01:
		hdrLen = 10
	case 0x03:
		if len(data) < 5 {
			return 0
		}
		hdrLen = 7 + int(data[4])
	case 0x04:
		hdrLen = 22
	default:
		return 0
	}

	if len(data) < hdrLen {
		return 0
	}
	return hdrLen
}

func (conn *UDPConn) Write(b []byte) (int, error) {
	conn.mutex.Lock()
	defer conn.mutex.Unlock()

	hdrLen := len(conn.header)
	need := hdrLen + len(b)
	var out []byte
	if need <= netutil.UDPBufferSize {
		bufPtr := netutil.GetUDPBuf()
		defer netutil.PutUDPBuf(bufPtr)
		out = (*bufPtr)[:need]
	} else {
		out = make([]byte, need)
	}
	copy(out, conn.header)
	copy(out[hdrLen:], b)
	if _, err := conn.Conn.Write(out); err != nil {
		return 0, err
	}

	return len(b), nil
}

func (conn *UDPConn) Read(b []byte) (int, error) {
	bufPtr := netutil.GetUDPBuf()
	defer netutil.PutUDPBuf(bufPtr)
	rbuf := *bufPtr
	for {
		n, err := conn.Conn.Read(rbuf)
		if err != nil {
			return 0, err
		}

		// drop malformed, fragmented and empty datagrams
		hdrLen := UDPHeaderLen(rbuf[:n])
		if hdrLen == 0 || rbuf[2] != 0 || n <= hdrLen {
			continue
		}

		return copy(b, rbuf[hdrLen:n]), nil
	}
}

func (conn *UDPConn) Close() error {
	err := conn.Conn.Close()
	if conn.tcpConn != nil {
		conn.tcpConn.Close()
	}
	return err
}
