package device

import "net/netip"

// IPRoute is a device's answer for one IPv4 destination, never a whole RIB.
// A zero prefix with no hops is valid only with an explicit not_found verdict.
type IPRoute struct {
	Prefix   netip.Prefix `json:"prefix,omitzero"`
	Default  bool         `json:"default"`
	NextHops []IPNextHop  `json:"next_hops"`
}

// IPNextHop describes one selected unicast path, not forwarding-plane proof.
type IPNextHop struct {
	Address    string `json:"address,omitempty"`
	VRF        string `json:"vrf,omitempty"`
	Interface  string `json:"interface,omitempty"`
	Protocol   string `json:"protocol"`
	Action     string `json:"action"`
	Preference uint32 `json:"preference"`
	Metric     uint32 `json:"metric"`
}
