package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestServiceConfigLoadOrder(t *testing.T) {
	var c ServiceConfig
	if err := json.Unmarshal([]byte(`{"profiles":["first","second"],"hosts":"hosts","proxy":"localhost:8080","vaddrprefix":"198.18.0.0/16","clients":["localhost"]}`), &c); err != nil {
		t.Fatal(err)
	}
	if c.VirtualAddrPrefix != "198.18.0.0/16" || c.SystemProxy != "localhost:8080" || len(c.Clients) != 1 || len(c.Profiles) != 2 || c.HostsFile != "hosts" {
		t.Fatalf("unexpected service configuration: %+v", c)
	}
	dir := t.TempDir()
	c.Profiles = []string{filepath.Join(dir, "first"), filepath.Join(dir, "second")}
	c.HostsFile = filepath.Join(dir, "hosts")
	previous := DefaultProfile
	t.Cleanup(func() { DefaultProfile = previous })
	DefaultProfile = new(Profile)
	for _, path := range []string{c.Profiles[0], c.Profiles[1], c.HostsFile} {
		err := c.LoadRules()
		if failure, ok := errors.AsType[*os.PathError](err); !ok || failure.Path != path {
			t.Fatalf("expected failure at %q, got %v", path, err)
		}
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.LoadRules(); err != nil {
		t.Fatal(err)
	}
}
