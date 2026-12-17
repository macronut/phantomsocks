//go:build pcap || tunnel || rawsocket || bpf

package netutil

import (
	"os/exec"
	"runtime"
	"strings"
)

// DefaultRouteDevice resolves the default interface. Windows reports an IPv4
// address, which each backend translates into its own device namespace.
func DefaultRouteDevice(deviceByIP func(string) string) (string, error) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux", "android":
		cmd = exec.Command("ip", "r")
	case "windows":
		cmd = exec.Command("route", "print", "0.0.0.0")
	case "darwin", "freebsd", "openbsd", "netbsd", "dragonfly", "solaris", "illumos":
		cmd = exec.Command("route", "-n", "get", "default")
	default:
		return "", nil
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", err
	}
	return routeDevice(runtime.GOOS, string(out), deviceByIP), nil
}

func routeDevice(platform, output string, deviceByIP func(string) string) string {
	for line := range strings.Lines(output) {
		switch platform {
		case "linux", "android":
			fields := strings.Fields(line)
			if len(fields) > 4 && fields[0] == "default" {
				return fields[4]
			}
		case "windows":
			fields := strings.Fields(line)
			if len(fields) >= 5 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
				if name := deviceByIP(fields[3]); name != "" {
					return name
				}
			}
		default:
			if iface, ok := strings.CutPrefix(strings.TrimSpace(line), "interface:"); ok {
				return strings.TrimSpace(iface)
			}
		}
	}
	return ""
}
