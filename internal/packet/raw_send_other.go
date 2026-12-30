//go:build !linux && (((darwin || freebsd) && rawsocket) || ((darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf))

package packet

import (
	"errors"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func supportsRawIPv6HeaderSend() bool { return false }

func sendRawIPv6HeaderTCP(
	ipLayer gopacket.NetworkLayer,
	tcpLayer *layers.TCP,
	payload []byte,
	hint uint32,
	ttl uint8,
	flowLabel uint32,
	options gopacket.SerializeOptions,
	count int,
) error {
	return errors.New("raw IPv6 header injection unsupported on this platform")
}
