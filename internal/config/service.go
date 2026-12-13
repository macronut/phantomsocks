package config

import "log/slog"

// ServiceConfig is the top-level JSON configuration for phantomsocks.
type ServiceConfig struct {
	VirtualAddrPrefix int    `json:"vaddrprefix,omitempty"`
	SystemProxy       string `json:"proxy,omitempty"`
	HostsFile         string `json:"hosts,omitempty"`

	Clients   []string         `json:"clients,omitempty"`
	Profiles  []string         `json:"profiles,omitempty"`
	DNS       []DNSConfig      `json:"dns,omitempty"`
	Inbounds  []InboundConfig  `json:"inbounds,omitempty"`
	Outbounds []OutboundConfig `json:"outbounds,omitempty"`
}

// LoadRules loads profiles in declaration order before applying the hosts file.
func (c *ServiceConfig) LoadRules() error {
	for _, filename := range c.Profiles {
		if err := LoadProfile(filename); err != nil {
			slog.Error("load profile failed", "file", filename, "err", err)
			return err
		}
	}

	if c.HostsFile != "" {
		if err := LoadHosts(c.HostsFile); err != nil {
			slog.Error("load hosts failed", "file", c.HostsFile, "err", err)
			return err
		}
	}
	return nil
}
