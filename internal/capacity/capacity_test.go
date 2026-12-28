package capacity_test

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/capacity"
)

func ports(n int) *device.Switch {
	sw := &device.Switch{Config: device.NewConfig()}
	sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete).With(device.DimInterfaces, evidence.StatusComplete).With(device.DimMACs, evidence.StatusComplete).With(device.DimPortChannels, evidence.StatusComplete).With(device.DimCDP, evidence.StatusComplete)
	for i := range n {
		name := fmt.Sprintf("Ethernet1/%d", i+1)
		sw.Config.Interfaces[name] = device.Interface{Name: name, Kind: device.KindEthernet}
		sw.State.Interfaces = append(sw.State.Interfaces, device.InterfaceStatus{Name: name, Status: "down", Reason: "Link not connected"})
	}
	return sw
}

func TestCapacityDistinguishesIdleFromUnobserved(t *testing.T) {
	t.Parallel()
	sw := ports(4)
	sw.State.Interfaces[0].Up = true
	i := sw.Config.Interfaces["Ethernet1/2"]
	i.AccessVLAN = 100
	sw.Config.Interfaces[i.Name] = i
	sw.State.Interfaces = sw.State.Interfaces[:3]
	s := capacity.Compute("", nil, []*device.Switch{sw}, capacity.DefaultLimits()).Switches[0]
	if s.Ports.Total != 4 || s.Ports.Used != -1 || s.PortsUnknown != 1 || s.PortsUp != 1 || s.PortsReserved != 1 || s.PortsIdle != 1 {
		t.Fatalf("port usage %+v", s)
	}
}

func TestPoolsFollowAutomaticReservations(t *testing.T) {
	t.Parallel()
	r := &fabric.Region{
		Switches:    []*fabric.Switch{{Name: "leaf", VTEP: fabric.AddrOf(netip.MustParseAddr("10.0.1.1"))}, {Name: "other"}},
		Networks:    []*fabric.Network{{VLAN: 100, VNI: 50000, Placement: fabric.PlaceAll}},
		Tenants:     []*fabric.Tenant{{VLAN: 101, L3VNI: 50001, Placement: fabric.PlaceAll}},
		VPCPairs:    []*fabric.VPCPair{{Domain: 10, AnycastVTEP: fabric.AddrOf(netip.MustParseAddr("10.0.1.2"))}, {Domain: 99}},
		Attachments: []*fabric.Attachment{{Switch: "leaf", Interface: "port-channel20"}},
		Underlay: &fabric.Underlay{LinkPrefix: 30, Pools: fabric.Pools{
			VPCDomains:   new(set.New(set.Range[uint16]{Min: 10, Max: 12})),
			PortChannels: new(set.New(set.Range[uint16]{Min: 20, Max: 23})),
			VLANs:        new(set.New(set.Range[uint16]{Min: 100, Max: 103})),
			L3VNIs:       new(set.New(set.Range[uint32]{Min: 50000, Max: 50003})),
			VTEP:         fabric.PrefixOf(netip.MustParsePrefix("10.0.1.0/29")),
			Links:        fabric.PrefixOf(netip.MustParsePrefix("10.1.0.0/28")),
		}},
	}
	sw := ports(0)
	sw.Name = "leaf"
	sw.Config.VPC = &device.VPCDomain{ID: 11}
	sw.Config.VLANs[100] = device.VLAN{VNI: 50000}
	sw.Config.VLANs[102] = device.VLAN{}
	sw.Config.VLANs[500] = device.VLAN{}
	sw.Config.EVPN[50002] = device.EVPNVNI{}
	sw.Config.Interfaces["port-channel88"] = device.Interface{Kind: device.KindPortChannel}
	sw.Config.Interfaces["Ethernet1/8"] = device.Interface{Kind: device.KindEthernet, ChannelGroup: 21}
	sw.Config.Interfaces["Loopback1"] = device.Interface{Kind: device.KindLoopback, Addresses: []netip.Prefix{
		netip.MustParsePrefix("10.0.1.1/32"), netip.MustParsePrefix("10.0.1.3/32"),
		netip.MustParsePrefix("10.1.0.1/30"), netip.MustParsePrefix("10.1.0.2/30"),
	}}
	sw.State.PortChannels = []device.PortChannel{{Group: 22}, {Group: 20}}
	got := capacity.Compute("dc", r, []*device.Switch{sw}, capacity.DefaultLimits())
	want := map[string][2]int{
		"VLAN": {3, 4}, "L3VNI": {3, 4}, "vPC 域号": {2, 3}, "port-channel 编号（单机最多）": {3, 4},
		"VTEP 地址池": {3, 7}, "anycast VTEP 地址池": {3, 7}, "互联子网": {1, 4},
	}
	for _, u := range got.Pools {
		if counts, ok := want[u.Name]; ok {
			if u.Used != counts[0] || u.Total != counts[1] {
				t.Errorf("%s = %d/%d, want %v", u.Name, u.Used, u.Total, counts)
			}
			delete(want, u.Name)
		}
	}
	if len(want) > 0 {
		t.Fatalf("pools missing: %v", want)
	}
}

func TestIdleNeedsBothNeighborAndBundleEvidence(t *testing.T) {
	t.Parallel()
	for _, dim := range []evidence.Dimension{device.DimPortChannels, device.DimCDP} {
		sw := ports(1)
		sw.Coverage = sw.Coverage.With(dim, evidence.StatusPartial)
		s := capacity.Compute("", nil, []*device.Switch{sw}, capacity.DefaultLimits()).Switches[0]
		if s.PortsUnknown != 1 || s.PortsIdle != 0 {
			t.Fatalf("%s: %+v", dim, s)
		}
	}
}

func TestTopPreservesFullCoverageAndRanksByPeak(t *testing.T) {
	t.Parallel()
	regions := []capacity.Region{{SwitchesTotal: 4, SwitchesAtLimit: 2, SwitchesIncomplete: 1, Switches: []capacity.Switch{
		{Name: "low", Ports: capacity.Usage{Used: 9, Total: 10}},
		{Name: "z", VLANs: capacity.Usage{Used: 123, Total: 100}},
		{Name: "a", MACs: capacity.Usage{Used: 123, Total: 100}},
	}}}
	top := capacity.Top(regions, 1)[0]
	if len(top.Switches) != 1 || top.Switches[0].Name != "a" || top.SwitchesTotal != 4 || top.SwitchesOmitted != 3 || top.SwitchesAtLimit != 2 || top.SwitchesIncomplete != 1 || regions[0].Switches[0].Name != "low" {
		t.Fatal(top)
	}
}

func TestUsageThresholdUsesUnroundedRatio(t *testing.T) {
	t.Parallel()
	macs := capacity.Usage{Used: 71999, Total: 90000}
	if macs.Percent() != 80 || macs.AtLeast(80) {
		t.Fatal("rounded display value changed the verdict")
	}
	macs.Used++
	if !macs.AtLeast(80) {
		t.Fatal("threshold itself should be included")
	}
	for _, u := range []capacity.Usage{{Total: 0}, {Total: 100, Used: -1}} {
		if u.AtLeast(0) {
			t.Fatal("unknown utilization considered known")
		}
	}
}
