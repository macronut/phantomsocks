//go:build !darwin && !linux && !windows

package sysproxy

import "net"

// SetProxy configures the system proxy for the given network interface.
func SetProxy(dev, address string, enabled bool) error {
	return nil
}

// SetKeepAlive configures TCP keepalive options on conn.
func SetKeepAlive(conn net.Conn) error {
	return nil
}

// InstallService installs the OS background service.
func InstallService(args ...string) {}

// RemoveService removes the OS background service.
func RemoveService() {}

// StartService starts the OS background service.
func StartService() {}

// StopService stops the OS background service.
func StopService() {}

// RunAsService runs start under the OS service manager when applicable.
func RunAsService(start func()) bool {
	return false
}
