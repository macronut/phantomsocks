package sysproxy

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"os"
	"syscall"
	"time"
)

var systemProxy string

// SetProxy configures DNS resolv file syncing on Linux when address uses the dns scheme.
func SetProxy(dev, address string, enabled bool) error {
	u, err := url.Parse(address)
	if err != nil {
		return err
	}

	if !enabled {
		systemProxy = ""
		return nil
	}

	systemProxy = address
	switch u.Scheme {
	case "dns":
		go func(nameserver, path string) {
			resolvContent := []byte("nameserver " + nameserver)
			for systemProxy != "" {
				content, err := os.ReadFile(path)
				if err == nil && !bytes.Equal(content, resolvContent) {
					os.WriteFile(path, resolvContent, 0644)
				}
				time.Sleep(10 * time.Second)
			}
		}(u.Host, u.Path)
	}

	return nil
}

// SetKeepAlive configures TCP keepalive parameters on Linux TCP connections.
func SetKeepAlive(conn net.Conn) error {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		conn = tlsConn.NetConn()
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return errors.New("not a TCP connection")
	}
	f, err := tcpConn.File()
	if err != nil {
		return err
	}
	defer f.Close()

	fd := int(f.Fd())
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1); err != nil {
		return err
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, 10); err != nil {
		return err
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, 3); err != nil {
		return err
	}
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, 5)
}

// InstallService is a no-op on Linux.
func InstallService() {}

// RemoveService is a no-op on Linux.
func RemoveService() {}

// StartService is a no-op on Linux.
func StartService() {}

// StopService is a no-op on Linux.
func StopService() {}

// RunAsService reports false on Linux.
func RunAsService(start func()) bool {
	return false
}
