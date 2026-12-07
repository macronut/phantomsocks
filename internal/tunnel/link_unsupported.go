//go:build tunnel && !pcap && !(linux && rawsocket) && !(windows && windivert)

package tunnel

import "net/netip"

func linkBackendSupported() bool { return false }

func openProtocol41Link(_, _ netip.Addr, _ string) (PacketLink, error) {
	return nil, ErrUnsupportedBackend
}
