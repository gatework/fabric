package device_test

import (
	"testing"

	"github.com/gatework/fabric/device"
)

func TestLogicalVirtualPeerLink(t *testing.T) {
	t.Parallel()
	const ready, failed, unknown = device.VPCReady, device.VPCFailed, device.VPCUnknown
	type edit = func(*device.Config, *device.VPCStatus)
	for _, tc := range []struct {
		name string
		want device.VPCHealth
		edit edit
	}{
		{"logical", ready, func(*device.Config, *device.VPCStatus) {}},
		{"physical member", failed, func(c *device.Config, _ *device.VPCStatus) {
			c.Interfaces["Ethernet1/1"] = device.Interface{ChannelGroup: 100}
		}},
		{"unrelated physical bundle", ready, func(c *device.Config, _ *device.VPCStatus) {
			c.Interfaces["Ethernet1/1"] = device.Interface{ChannelGroup: 101}
		}},
		{"shutdown", failed, func(c *device.Config, _ *device.VPCStatus) {
			c.Interfaces["port-channel100"] = device.Interface{PeerLink: true, Admin: device.AdminDown}
		}},
		{"second link", failed, func(c *device.Config, _ *device.VPCStatus) {
			c.Interfaces["port-channel101"] = device.Interface{PeerLink: true}
		}},
		{"different domain", failed, func(_ *device.Config, v *device.VPCStatus) { v.DomainID++ }},
		{"physical mode", failed, func(_ *device.Config, v *device.VPCStatus) { v.VirtualPeerLink = false }},
		{"per VLAN failure", failed, func(_ *device.Config, v *device.VPCStatus) { v.PerVLANConsistent = false }},
		{"type 2 failure", failed, func(_ *device.Config, v *device.VPCStatus) { v.Type2Consistent = false }},
		{"missing runtime", unknown, func(_ *device.Config, v *device.VPCStatus) { v.PeerLinks = nil }},
		{"missing row and failed", failed, func(_ *device.Config, v *device.VPCStatus) {
			v.PeerLinks, v.PerVLANConsistent = nil, false
		}},
		{"different port", failed, func(_ *device.Config, v *device.VPCStatus) { v.PeerLinks[0].Port = "Po101" }},
		{"down", failed, func(_ *device.Config, v *device.VPCStatus) { v.PeerLinks[0].Up = false }},
		{"missing source", unknown, func(c *device.Config, _ *device.VPCStatus) { c.VPC.VirtualPeerLinkSource = "" }},
		{"loop", failed, func(c *device.Config, _ *device.VPCStatus) { c.VPC.VirtualPeerLinkSource = c.VPC.VirtualPeerLink }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := &device.Config{
				VPC: &device.VPCDomain{
					ID: 10, VirtualPeerLink: "192.0.2.2", VirtualPeerLinkSource: "192.0.2.1", VirtualPeerLinkDSCP: 56,
				},
				Interfaces: map[string]device.Interface{"port-channel100": {Kind: device.KindPortChannel, PeerLink: true}},
			}
			v := &device.VPCStatus{
				DomainID: 10, VirtualPeerLink: true, PeerOK: true, KeepaliveOK: true,
				ConsistencyOK: true, PerVLANConsistent: true, Type2Consistent: true,
				PeerLinks: []device.VPCLink{{Port: "Po100", Up: true}},
			}
			tc.edit(cfg, v)
			if got := v.DomainHealth(cfg); got != tc.want || v.ReadyForChange(cfg) != (tc.want == ready) {
				t.Fatalf("health %d, change ready %v, want %d", got, v.ReadyForChange(cfg), tc.want)
			}
		})
	}
}
