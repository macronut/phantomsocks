//go:build !quicgo

package proxy

import (
	"errors"
	"testing"

	"github.com/macronut/phantomsocks/internal/config"
)

func TestHTTP3ProxyStubDisabled(t *testing.T) {
	if HTTP3Supported() {
		t.Fatal("HTTP3Supported() = true without -tags quicgo")
	}
	ob := &config.Outbound{
		Protocol: config.ProtocolHTTP,
		Address:  "proxy.example.com:443",
		Hints:    config.Hints{HTTP: config.HTTPHintHTTP3, UDP: config.UDPHintUDP | config.UDPHintQUIC},
	}
	if _, _, err := DialTCP(ob, "example.com", 443, nil, 0, 0); !errors.Is(err, ErrHTTP3NotEnabled) {
		t.Fatalf("DialTCP(http3) err = %v, want ErrHTTP3NotEnabled", err)
	}
	if _, err := DialUDP(ob, "example.com", 53); !errors.Is(err, ErrHTTP3NotEnabled) {
		t.Fatalf("DialUDP(http3) err = %v, want ErrHTTP3NotEnabled", err)
	}
}
