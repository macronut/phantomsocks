//go:build !tunnel || !linux

package tunproxy

import (
	"errors"
	"runtime"
)

// Server is a stub TUN inbound handle used when built without -tags tunnel or on non-Linux hosts.
type Server struct{}

// Name returns an empty device name on unsupported builds.
func (*Server) Name() string { return "" }

// Close is a no-op on unsupported builds.
func (*Server) Close() error { return nil }

// Start returns an error explaining how to enable the Linux TUN inbound.
func Start(_ Options) (*Server, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("TUN inbound is only supported on Linux")
	}
	return nil, errors.New("TUN inbound requires building with -tags tunnel")
}
