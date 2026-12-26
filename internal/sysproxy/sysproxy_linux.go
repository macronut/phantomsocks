package sysproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"os"
	"sync"
	"time"
)

var (
	sysProxyMu       sync.Mutex
	sysProxyCancel   context.CancelFunc
	origResolvPath   string
	origResolvBackup []byte
)

func syncResolvFile(ctx context.Context, nameserver, path string) {
	resolvContent := []byte("nameserver " + nameserver + "\n")
	writeOnce := func() {
		content, err := os.ReadFile(path)
		if err == nil && !bytes.Equal(content, resolvContent) {
			if err := os.WriteFile(path, resolvContent, 0644); err != nil {
				slog.Warn("update resolv file failed", "path", path, "err", err)
			}
		}
	}
	writeOnce()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			writeOnce()
		}
	}
}

// SetProxy configures DNS resolv file syncing on Linux when address uses the dns scheme.
func SetProxy(dev, address string, enabled bool) error {
	u, err := url.Parse(address)
	if err != nil {
		return err
	}

	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()

	if sysProxyCancel != nil {
		sysProxyCancel()
		sysProxyCancel = nil
	}

	if !enabled {
		if origResolvPath != "" && origResolvBackup != nil {
			err = os.WriteFile(origResolvPath, origResolvBackup, 0644)
			origResolvPath, origResolvBackup = "", nil
			return err
		}
		return nil
	}

	switch u.Scheme {
	case "dns":
		if origResolvPath == "" {
			if orig, readErr := os.ReadFile(u.Path); readErr == nil {
				origResolvPath, origResolvBackup = u.Path, orig
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		sysProxyCancel = cancel
		go syncResolvFile(ctx, u.Host, u.Path)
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
