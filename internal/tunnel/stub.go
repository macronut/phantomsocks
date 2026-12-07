//go:build !tunnel

package tunnel

// Supported reports whether this binary was built with 6in4/6to4 tunnel support.
func Supported() bool {
	return false
}

// New returns ErrNotEnabled when built without -tags tunnel.
func New(Config) (Endpoint, error) {
	return nil, ErrNotEnabled
}
