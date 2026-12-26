package sysproxy

import (
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
)

func findDarwinNetworkService(out, dev string) (string, bool) {
	for networkService := range strings.SplitSeq(out, "\n\n") {
		lines := strings.Split(strings.TrimSpace(networkService), "\n")
		if len(lines) < 2 {
			continue
		}
		_, name, ok := strings.Cut(lines[len(lines)-2], ") ")
		if !ok {
			continue
		}
		fields := strings.Fields(lines[len(lines)-1])
		if len(fields) == 0 {
			continue
		}
		en := strings.TrimSuffix(fields[len(fields)-1], ")")
		if dev == en {
			return strings.TrimSpace(name), true
		}
	}
	return "", false
}

// SetProxy configures the macOS network proxy or DNS servers for dev.
func SetProxy(dev, address string, enabled bool) error {
	outBytes, err := exec.Command("networksetup", "-listnetworkserviceorder").Output()
	if err != nil {
		return err
	}
	out := string(outBytes)

	u, err := url.Parse(address)
	if err != nil {
		return err
	}

	var proxyProtocol, proxyState string
	switch u.Scheme {
	case "http":
		proxyProtocol = "-setwebproxy"
		proxyState = "-setwebproxystate"
	case "socks":
		proxyProtocol = "-setsocksfirewallproxy"
		proxyState = "-setsocksfirewallproxystate"
	case "dns":
		proxyProtocol = "-setdnsservers"
	default:
		return nil
	}

	serviceName, found := findDarwinNetworkService(out, dev)
	if !found {
		return fmt.Errorf("network service not found for device %q", dev)
	}

	if enabled {
		if proxyState == "" {
			return exec.Command("networksetup", proxyProtocol, serviceName, u.Host).Run()
		}

		addr, err := net.ResolveTCPAddr("tcp", u.Host)
		if err != nil {
			return err
		}

		if err := exec.Command("networksetup", proxyProtocol, serviceName, addr.IP.String(), strconv.Itoa(addr.Port)).Run(); err != nil {
			return err
		}
		return exec.Command("networksetup", proxyState, serviceName, "on").Run()
	}

	if proxyState == "" {
		return exec.Command("networksetup", proxyProtocol, serviceName, "empty").Run()
	}

	return exec.Command("networksetup", proxyState, serviceName, "off").Run()
}

// SetKeepAlive is a no-op on macOS.
func SetKeepAlive(conn net.Conn) error {
	return nil
}

// InstallService registers the system service.
func InstallService(args ...string) { serviceAction("darwin", "install", args) }

// RemoveService stops and unregisters the system service.
func RemoveService() { serviceAction("darwin", "remove", nil) }

// StartService starts the system service.
func StartService() { serviceAction("darwin", "start", nil) }

// StopService stops the system service.
func StopService() { serviceAction("darwin", "stop", nil) }

// RunAsService reports false on macOS.
func RunAsService(start func()) bool {
	return false
}
