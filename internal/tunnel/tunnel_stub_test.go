//go:build !tunnel

package tunnel

import (
	"errors"
	"testing"
)

func TestStubDisabled(t *testing.T) {
	if Supported() {
		t.Fatal("Supported() = true without -tags tunnel, want false")
	}
	ep, err := New(Config{Protocol: Protocol6in4})
	if ep != nil {
		t.Fatalf("New() returned non-nil endpoint: %v", ep)
	}
	if !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("New() error = %v, want %v", err, ErrNotEnabled)
	}
}
