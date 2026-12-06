package resolver

import (
	"encoding/binary"
	"testing"

	"github.com/macronut/phantomsocks/internal/dns"
)

func TestShortDNSRequest(t *testing.T) {
	for n := range 12 {
		_, response := NSRequest(make([]byte, n), true)
		if len(response) != 0 {
			t.Fatalf("short request of length %d produced a response", n)
		}
	}

	request := dns.PackRequest("example.com", 1, 123, "", 0)
	response := dns.BuildServfail(request)
	if len(response) != len(request) || binary.BigEndian.Uint16(response[:2]) != 123 || response[3] != 0x82 {
		t.Fatalf("invalid SERVFAIL response: %x", response)
	}
}
