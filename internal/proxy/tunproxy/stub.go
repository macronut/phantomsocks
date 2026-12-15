//go:build !tunnel || (!linux && !darwin)

package tunproxy

import (
	"errors"
	"runtime"
)

// Server is a stub TUN inbound handle used when built without -tags tunnel or on unsupported hosts.
type Server struct{}

// Name returns an empty device name on unsupported builds.
func (*Server) Name() string { return "" }

// Close is a no-op on unsupported builds.
func (*Server) Close() error { return nil }

// Start returns an error explaining how to enable the TUN inbound.
func Start(_ Options) (*Server, error) {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" && runtime.GOOS != "darwin" && runtime.GOOS != "ios" {
		return nil, errors.New("TUN inbound is only supported on Linux/Android/macOS/iOS")
	}
	return nil, errors.New("TUN inbound requires building with -tags tunnel")
}

// StartFromFD returns an error on unsupported builds.
func StartFromFD(_ int, _ int, _ StackConfig) (*Server, error) {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" && runtime.GOOS != "darwin" && runtime.GOOS != "ios" {
		return nil, errors.New("TUN inbound is only supported on Linux/Android/macOS/iOS")
	}
	return nil, errors.New("TUN inbound requires building with -tags tunnel")
}
