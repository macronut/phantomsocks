//go:build !linux

package tproxy

// ServeUDP is unsupported on non-Linux platforms.
func ServeUDP(address string) {}
