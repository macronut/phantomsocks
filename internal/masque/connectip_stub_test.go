//go:build !masque

package masque

import (
	"errors"
	"testing"
)

func TestConnectIPStubDisabled(t *testing.T) {
	if ConnectIPSupported() {
		t.Fatal("ConnectIPSupported() = true without -tags masque")
	}
	ep, err := NewConnectIP(ConnectIPConfig{Address: "masque.example.com:443"})
	if !errors.Is(err, ErrConnectIPNotEnabled) {
		t.Fatalf("NewConnectIP() = (%v, %v), want ErrConnectIPNotEnabled", ep, err)
	}
}
