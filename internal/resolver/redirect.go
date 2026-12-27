package resolver

import (
	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/packet"
)

// RedirectDNS intercepts outbound UDP port 53 traffic when supported by the packet backend,
// answering domains routed to non-default outbounds via NSRequest.
func RedirectDNS() {
	packet.Current().RedirectDNS(func(qname string, request []byte) ([]byte, bool) {
		outbound, _ := config.DefaultProfile.GetOutbound(qname)
		if outbound != nil && outbound != config.GetDefaultOutbound() {
			_, response := NSRequest(request, true)
			return response, true
		}
		return nil, false
	})
}
