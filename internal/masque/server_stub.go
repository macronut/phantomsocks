//go:build !masque

package masque

import "io"

func Listen(ServerConfig, OpenBridge, OpenUDP) (io.Closer, error) { return nil, ErrConnectIPNotEnabled }
