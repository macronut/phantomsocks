//go:build !tunnel && !masque

package tunproxy

import "errors"

// PacketBridge is a stub used when built without -tags tunnel.
type PacketBridge struct{}

// NewPacketBridge returns an error when built without -tags tunnel.
func NewPacketBridge(_ int, _ StackConfig, _ func(packet []byte, family int)) (*PacketBridge, error) {
	return nil, errors.New("TUN packet bridge requires building with -tags tunnel")
}

// InjectInbound returns an error when built without -tags tunnel.
func (*PacketBridge) InjectInbound(_ []byte) error {
	return errors.New("TUN packet bridge requires building with -tags tunnel")
}

// Close is a no-op stub.
func (*PacketBridge) Close() error { return nil }
