package netutil

import (
	"errors"
	"log/slog"
	"net"
	"syscall"
)

// UDPTTLWriter is an optional interface implemented by connections (or mocks)
// that support sending UDP datagrams with an explicit IP TTL / Hop Limit.
type UDPTTLWriter interface {
	WriteWithTTL(datagrams [][]byte, ttl int) error
}

func udpTTLOption(conn *net.UDPConn) (level, opt int, ok bool) {
	addr, _ := conn.RemoteAddr().(*net.UDPAddr)
	if addr == nil || addr.IP == nil {
		addr, _ = conn.LocalAddr().(*net.UDPAddr)
	}
	if addr == nil || addr.IP == nil {
		return 0, 0, false
	}
	if addr.IP.To4() != nil {
		return syscall.IPPROTO_IP, syscall.IP_TTL, true
	}
	return syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, true
}

// SetUDPConnTTL sets the IP TTL or IPv6 Hop Limit on conn and returns the previous value.
func SetUDPConnTTL(conn *net.UDPConn, ttl int) (int, error) {
	level, opt, ok := udpTTLOption(conn)
	if !ok {
		return 0, errors.New("unsupported UDP address")
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var prev int
	var setErr error
	err = rawConn.Control(func(fd uintptr) {
		var getErr error
		prev, getErr = udpGetsockoptInt(fd, level, opt)
		if getErr != nil {
			prev = 0
		}
		setErr = udpSetsockoptInt(fd, level, opt, ttl)
	})
	if err != nil {
		return 0, err
	}
	if setErr != nil {
		return 0, setErr
	}
	return prev, nil
}

// RestoreUDPConnTTL restores the IP TTL or IPv6 Hop Limit on conn.
func RestoreUDPConnTTL(conn *net.UDPConn, ttl int) error {
	level, opt, ok := udpTTLOption(conn)
	if !ok {
		return errors.New("unsupported UDP address")
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	err = rawConn.Control(func(fd uintptr) {
		setErr = udpSetsockoptInt(fd, level, opt, ttl)
	})
	if err != nil {
		return err
	}
	return setErr
}

// CanWriteUDPWithTTL reports whether conn supports temporary TTL overrides.
func CanWriteUDPWithTTL(conn net.Conn) bool {
	if _, ok := conn.(UDPTTLWriter); ok {
		return true
	}
	_, ok := conn.(*net.UDPConn)
	return ok
}

// WriteUDPDatagramsWithTTL temporarily lowers conn's TTL, writes datagrams, and restores TTL.
func WriteUDPDatagramsWithTTL(conn net.Conn, datagrams [][]byte, ttl, restoreTTL int) error {
	if len(datagrams) == 0 || ttl <= 0 {
		return nil
	}
	if writer, ok := conn.(UDPTTLWriter); ok {
		return writer.WriteWithTTL(datagrams, ttl)
	}
	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		return nil
	}
	prevTTL, err := SetUDPConnTTL(udpConn, ttl)
	if err != nil {
		slog.Warn("UDP set TTL failed", "err", err)
		return nil
	}
	if prevTTL == 0 {
		if restoreTTL > 0 {
			prevTTL = restoreTTL
		} else {
			prevTTL = defaultUDPTTL
		}
	}
	var writeErr error
	for _, datagram := range datagrams {
		if _, err := udpConn.Write(datagram); err != nil {
			writeErr = err
			break
		}
	}
	if restoreErr := RestoreUDPConnTTL(udpConn, prevTTL); restoreErr != nil {
		return restoreErr
	}
	return writeErr
}
