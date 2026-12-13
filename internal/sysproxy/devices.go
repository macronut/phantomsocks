package sysproxy

import "log/slog"

// SetProxyForDevices applies the setting to each device even if one fails.
func SetProxyForDevices(devices []string, address string, enabled bool) {
	if address == "" {
		return
	}
	message := "set system proxy failed"
	if !enabled {
		message = "clear system proxy failed"
	}
	for _, dev := range devices {
		if err := SetProxy(dev, address, enabled); err != nil {
			slog.Error(message, "device", dev, "err", err)
		}
	}
}
