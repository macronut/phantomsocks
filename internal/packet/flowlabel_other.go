//go:build unix && !linux && !darwin && !freebsd

package packet

func disableIPv6AutoFlowLabel(int) {}
