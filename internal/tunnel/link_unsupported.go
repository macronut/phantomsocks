//go:build tunnel && !pcap && !(linux && rawsocket) && !((darwin || freebsd) && rawsocket) && !((darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf) && !(windows && windivert)

package tunnel

import "net/netip"

func linkBackendSupported() bool { return false }

func openProtocol41Link(_, _ netip.Addr, _ string) (PacketLink, error) {
	return nil, ErrUnsupportedBackend
}
