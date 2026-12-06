//go:build !linux

package tproxy

// ServeTCP is unsupported on non-Linux platforms.
func ServeTCP(address string) {}
