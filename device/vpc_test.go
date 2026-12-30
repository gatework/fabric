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
	c := &device.Config{VPC: &device.VPCDomain{ID: 10, VirtualPeerLink: "192.0.2.1", VirtualPeerLinkSource: "192.0.2.2"}, Interfaces: map[string]device.Interface{}}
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

func TestPureVirtualPeerLinkRequiresEndpoints(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src, dst string
		want           device.VPCHealth
	}{
		{"valid", "192.0.2.1", "192.0.2.2", device.VPCReady},
		{"missing source", "", "192.0.2.2", device.VPCUnknown},
		{"missing destination", "192.0.2.1", "", device.VPCUnknown},
		{"malformed", "invalid", "192.0.2.2", device.VPCUnknown},
		{"non IPv4", "2001:db8::1", "192.0.2.2", device.VPCUnknown},
		{"same endpoints", "192.0.2.2", "192.0.2.2", device.VPCFailed},
		{"multicast", "192.0.2.2", "224.0.0.1", device.VPCFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, v := boundMembers(2)
			c.VPC.VirtualPeerLinkSource = tc.src
			c.VPC.VirtualPeerLink = tc.dst
			for _, rows := range [][]device.VPCLink{nil, {{Port: "Po100", Up: true}}} {
				v.PeerLinks = rows
				if got := v.DomainHealth(c); got != tc.want || v.ReadyForChange(c) != (tc.want == device.VPCReady) {
					t.Errorf("rows %v health %d, change ready %v, want %d", rows, got, v.ReadyForChange(c), tc.want)
				}
			}
		})
	}
}

func TestPeerLinkCannotReuseServerBundle(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"both", "configured", "observed"} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			c, v := boundMembers(1)
			v.PeerLinks = []device.VPCLink{{Port: "Po10", Up: true}}
			switch source {
			case "configured":
				v.Members = nil
			case "observed":
				delete(c.Interfaces, "port-channel10")
			}
			if v.DomainHealth(c) != device.VPCFailed || v.ReadyForChange(c) {
				t.Fatal("member also accepted as synchronization link")
			}
		})
	}
}

func TestMissingRowCannotHideExplicitFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*device.Config, *device.VPCStatus)
	}{
		{"logical physical overlap", func(c *device.Config, v *device.VPCStatus) {
			c.Interfaces["port-channel100"] = device.Interface{PeerLink: true}
			c.Interfaces["Ethernet1/1"] = device.Interface{ChannelGroup: 100}
		}},
		{"configured link taken by runtime member", func(c *device.Config, v *device.VPCStatus) {
			c.Interfaces["port-channel100"] = device.Interface{PeerLink: true}
			v.Members[0].Port = "Po100"
		}},
		{"known multicast destination", func(c *device.Config, v *device.VPCStatus) {
			c.VPC.VirtualPeerLinkSource = ""
			c.VPC.VirtualPeerLink = "224.0.0.1"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, v := boundMembers(1)
			tc.edit(c, v)
			if got := v.DomainHealth(c); got != device.VPCFailed {
				t.Errorf("known conflicting evidence, got health=%v", got)
			}
		})
	}
}
