// Package control exposes runtime administrative commands (host lookup,
// profile loading, and DNS cache flushing) for callers such as a WebUI.
package control

import (
	"errors"
	"net"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/resolver"
)

var (
	// ErrEmptyDomain is returned when LookupHost is called with an empty domain.
	ErrEmptyDomain = errors.New("domain is required")
	// ErrEmptyFilename is returned when LoadProfile is called with an empty filename.
	ErrEmptyFilename = errors.New("profile filename is required")
	// ErrNoDefaultProfile is returned when the active routing profile has not been initialized.
	ErrNoDefaultProfile = errors.New("default profile is not initialized")
	// ErrNoOutbound is returned when no outbound matches the target domain.
	ErrNoOutbound = errors.New("no outbound configured for domain")
)

// LookupHost resolves domain using the active profile's matched outbound.
func LookupHost(domain string) ([]net.IP, error) {
	if domain == "" {
		return nil, ErrEmptyDomain
	}
	if config.DefaultProfile == nil {
		return nil, ErrNoDefaultProfile
	}
	outbound, _ := config.DefaultProfile.GetOutbound(domain)
	if outbound == nil {
		return nil, ErrNoOutbound
	}
	_, addrs := resolver.NSLookup(outbound, domain, 0)
	return addrs, nil
}

// LoadProfile loads routing rules from filename into the active profile.
func LoadProfile(filename string) error {
	if filename == "" {
		return ErrEmptyFilename
	}
	if config.DefaultProfile == nil {
		return ErrNoDefaultProfile
	}
	return config.LoadProfile(filename)
}

// FlushDNS clears dynamic (non-zero TTL) DNS cache entries.
// Passing "" or "all" flushes all cached domains; otherwise only target is flushed.
// It returns the number of cache entries that had dynamic hints cleared.
func FlushDNS(target string) int {
	if target == "" || target == "all" {
		return dns.FlushAllCache()
	}
	if dns.FlushCache(target) {
		return 1
	}
	return 0
}
