package packet

import "net"

// Backend abstracts the active packet-capture / raw-injection implementation
// (user, pcap, rawsocket, or windivert).
type Backend interface {
	Name() string
	Hints() map[string]Hints
	SupportsInjection() bool
	DefaultDevice() string
	StartMonitor(devices []string) bool
	DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error)
	ModifyAndSendPacket(connInfo *ConnectionInfo, payload []byte, tcpHint uint32, ttl uint8, count int) error
	SendUDPPacket(laddr, raddr *net.UDPAddr, payload []byte, ttl uint8) error
	Redirect(dst string, toPort int, forward bool)
	RedirectDNS(handle func(qname string, request []byte) ([]byte, bool))
}

// baseBackend supplies default no-op implementations for optional backend capabilities.
type baseBackend struct{}

func (baseBackend) DefaultDevice() string                                         { return "" }
func (baseBackend) StartMonitor(devices []string) bool                            { return false }
func (baseBackend) SendUDPPacket(*net.UDPAddr, *net.UDPAddr, []byte, uint8) error { return nil }
func (baseBackend) Redirect(dst string, toPort int, forward bool)                 {}
func (baseBackend) RedirectDNS(func(qname string, request []byte) ([]byte, bool)) {}

// Current returns the active compiled Backend implementation.
func Current() Backend {
	return defaultBackend
}
