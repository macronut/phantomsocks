package sysproxy

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"os"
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

// SetKeepAlive configures TCP keepalive parameters on Linux TCP connections without switching conn to blocking mode.
func SetKeepAlive(conn net.Conn) error {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		conn = tlsConn.NetConn()
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return errors.New("not a TCP connection")
	}
	return tcpConn.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable:   true,
		Idle:     10 * time.Second,
		Interval: 5 * time.Second,
		Count:    3,
	})
}

// InstallService registers the system service.
func InstallService(args ...string) { serviceAction("linux", "install", args) }

// RemoveService stops and unregisters the system service.
func RemoveService() { serviceAction("linux", "remove", nil) }

// StartService starts the system service.
func StartService() { serviceAction("linux", "start", nil) }

// StopService stops the system service.
func StopService() { serviceAction("linux", "stop", nil) }

// RunAsService reports false on Linux.
func RunAsService(start func()) bool {
	return false
}
