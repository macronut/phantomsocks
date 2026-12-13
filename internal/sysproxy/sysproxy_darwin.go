package sysproxy

import (
	"net"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
)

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

	var serviceName string
	for networkService := range strings.SplitSeq(out, "\n\n") {
		lines := strings.Split(networkService, "\n")
		linesLen := len(lines)
		if linesLen < 2 {
			continue
		}

		serviceName = lines[linesLen-2][4:]
		fields := strings.Split(lines[linesLen-1], " ")
		en := fields[len(fields)-1]
		en = en[:len(en)-1]

		if dev == en {
			break
		}
	}

	if enabled {
		if proxyState == "" {
			cmd := exec.Command("networksetup", proxyProtocol, serviceName, u.Host)
			if err := cmd.Start(); err != nil {
				return err
			}
			return nil
		}

		addr, err := net.ResolveTCPAddr("tcp", u.Host)
		if err != nil {
			return err
		}

		cmd := exec.Command("networksetup", proxyProtocol, serviceName, addr.IP.String(), strconv.Itoa(addr.Port))
		if err := cmd.Start(); err != nil {
			return err
		}
		cmd = exec.Command("networksetup", proxyState, serviceName, "on")
		if err := cmd.Start(); err != nil {
			return err
		}
		return nil
	}

	if proxyState == "" {
		cmd := exec.Command("networksetup", proxyProtocol, serviceName, "empty")
		if err := cmd.Start(); err != nil {
			return err
		}
		return nil
	}

	cmd := exec.Command("networksetup", proxyState, serviceName, "off")
	if err := cmd.Start(); err != nil {
		return err
	}
	return nil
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
