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
	sysProxyDone     chan struct{}
	origResolvPath   string
	origResolvBackup []byte
)

func syncResolvFile(ctx context.Context, nameserver, path string, done chan struct{}) {
	defer close(done)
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
	for sysProxyCancel != nil || sysProxyDone != nil {
		if sysProxyCancel != nil {
			sysProxyCancel()
			sysProxyCancel = nil
		}
		if done := sysProxyDone; done != nil {
			sysProxyMu.Unlock()
			<-done
			sysProxyMu.Lock()
			if sysProxyDone == done {
				sysProxyDone = nil
			}
		}
	}
	defer sysProxyMu.Unlock()

	restoreResolv := func() error {
		if origResolvPath != "" && origResolvBackup != nil {
			restoreErr := os.WriteFile(origResolvPath, origResolvBackup, 0644)
			origResolvPath, origResolvBackup = "", nil
			return restoreErr
		}
		origResolvPath, origResolvBackup = "", nil
		return nil
	}

	if !enabled {
		return restoreResolv()
	}

	if origResolvPath != "" && (u.Scheme != "dns" || origResolvPath != u.Path) {
		if restoreErr := restoreResolv(); restoreErr != nil {
			slog.Warn("restore previous resolv file failed", "err", restoreErr)
		}
	}

	switch u.Scheme {
	case "dns":
		if origResolvPath == "" {
			if orig, readErr := os.ReadFile(u.Path); readErr == nil {
				origResolvPath, origResolvBackup = u.Path, orig
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		sysProxyCancel = cancel
		sysProxyDone = done
		go syncResolvFile(ctx, u.Host, u.Path, done)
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
