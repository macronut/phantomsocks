//go:build !quicgo

package dns

const doh3Supported = false

type doh3Client struct{}

func (c *doh3Client) close() {}

func (u *Upstream) lookupHTTPS3(_ []byte, _ *Dialers) ([]byte, error) {
	return nil, ErrUnknownProtocol
}
