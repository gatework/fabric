package device

import (
	"net/netip"
	"strings"
)

// MatchesCollectionIdentity applies inventory checks to published evidence.
// Loopback transports are useful for local simulations. Unlike a routable
// inventory address, loopback must be explicit on the management interface.
func (c *Config) MatchesCollectionIdentity(name string, addr netip.Addr) bool {
	if c == nil {
		return false
	}
	if !addr.IsLoopback() {
		return c.MatchesIdentity(name, addr)
	}
	if name == "" || !strings.EqualFold(c.Hostname, name) || addr.Zone() != "" {
		return false
	}
	for _, port := range c.Interfaces {
		if port.Kind != KindMgmt {
			continue
		}
		for _, a := range port.Addresses {
			if a.Addr().Unmap() == addr.Unmap() {
				return true
			}
		}
	}
	return false
}
