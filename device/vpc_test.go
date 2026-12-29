package device_test

import (
	"strconv"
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

func TestReadyForChangeRequiresExactBindings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*device.Config, *device.VPCStatus)
	}{
		{"missing", func(_ *device.Config, v *device.VPCStatus) { v.Members = v.Members[:1] }},
		{"swapped", func(_ *device.Config, v *device.VPCStatus) { v.Members[0].Port, v.Members[1].Port = "Po20", "Po10" }},
		{"duplicate id", func(_ *device.Config, v *device.VPCStatus) { v.Members[1].ID = 10 }},
		{"duplicate port", func(_ *device.Config, v *device.VPCStatus) { v.Members[1].Port = "port-channel10" }},
		{"duplicate declaration", func(c *device.Config, _ *device.VPCStatus) { c.Interfaces["Po10"] = device.Interface{VPC: 10} }},
		{"runtime only", func(c *device.Config, _ *device.VPCStatus) { delete(c.Interfaces, "port-channel10") }},
		{"shutdown", func(c *device.Config, _ *device.VPCStatus) {
			c.Interfaces["port-channel10"] = device.Interface{VPC: 10, Admin: device.AdminDown}
		}},
		{"invalid port", func(c *device.Config, v *device.VPCStatus) {
			delete(c.Interfaces, "port-channel10")
			c.Interfaces["port-channel0"] = device.Interface{VPC: 10}
			v.Members[0].Port = "Po0"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, v := boundMembers(2)
			if !v.ReadyForChange(c) {
				t.Fatal("valid abbreviation refused")
			}
			tc.change(c, v)
			if v.ReadyForChange(c) {
				t.Fatal("accepted incomplete or contradictory member bindings")
			}
		})
	}
}

func boundMembers(n int) (*device.Config, *device.VPCStatus) {
	c := &device.Config{VPC: &device.VPCDomain{ID: 10, VirtualPeerLink: "192.0.2.1"}, Interfaces: map[string]device.Interface{}}
	v := &device.VPCStatus{DomainID: 10, VirtualPeerLink: true, PeerOK: true, KeepaliveOK: true, ConsistencyOK: true, PerVLANConsistent: true, Type2Consistent: true}
	for i := 1; i <= n; i++ {
		id := i * 10
		c.Interfaces["port-channel"+strconv.Itoa(id)] = device.Interface{VPC: id}
		v.Members = append(v.Members, device.VPCMember{ID: id, Port: "Po" + strconv.Itoa(id), Up: true, Consistent: true, VLANs: "100"})
	}
	return c, v
}

func BenchmarkReadyForChangeMembers(b *testing.B) {
	c, v := boundMembers(256)
	for b.Loop() {
		if !v.ReadyForChange(c) {
			b.Fatal("valid members refused")
		}
	}
}
