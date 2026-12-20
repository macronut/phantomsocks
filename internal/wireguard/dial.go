package wireguard

import "net"

// DialUDP opens a connected datagram session on the selected outer route.
type DialUDP func(host string, port int) (net.Conn, error)
