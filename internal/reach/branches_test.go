package reach

import (
	"reflect"
	"slices"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/netops/v2/evidence"
)

func TestDualHomedTraceChecksEveryBranch(t *testing.T) {
	t.Parallel()
	const src, dst = "0200.0000.0001", "0200.0000.0002"
	a, b := dualLeaf("a", "192.0.2.1", "192.0.2.2"), dualLeaf("b", "192.0.2.2", "192.0.2.1")
	a.Config.Interfaces["Ethernet1/5"] = device.Interface{Kind: device.KindEthernet, Mode: fabric.PortTrunk, Layer2: true}
	a.State.MACs = append(a.State.MACs, device.MACEntry{VLAN: 100, MAC: dst, Port: "Eth1/5"})
	a.State.Interfaces = append(a.State.Interfaces, device.InterfaceStatus{Name: "Ethernet1/5", Up: true})
	b.State.Interfaces[0].Up = false
	switches := []*device.Switch{a, b}
	trace := func() Trace {
		t.Helper()
		r := endpoint.Region{Name: "r", Switches: switches, Peers: map[string]string{"a": "b", "b": "a"}}
		f := Fabric{Index: endpoint.Build([]endpoint.Region{r}), Switches: switches}
		tr, err := f.Trace(src, dst)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	got := trace()
	if got.Verdict != topology.VerdictUnknown || got.Break != nil || !slices.ContainsFunc(got.Hops, func(h Hop) bool { return h.Step == "冗余降级" }) {
		t.Errorf("missed one failed branch %+v", got)
	}
	slices.Reverse(switches)
	if !reflect.DeepEqual(got, trace()) {
		t.Fatal("switch order changed result")
	}
	a.State.Interfaces[0].Up = false
	if tr := trace(); tr.Verdict != topology.VerdictFail || tr.Break == nil {
		t.Fatal(tr)
	}
	b.State.Interfaces = nil
	if tr := trace(); tr.Verdict != topology.VerdictUnknown || tr.Break != nil {
		t.Fatalf("missing evidence reported outage %+v", tr)
	}
}

func dualLeaf(name, local, peer string) *device.Switch {
	sw := &device.Switch{Name: name, Region: "r", Config: device.NewConfig()}
	for _, d := range []evidence.Dimension{device.DimConfig, device.DimMACs, device.DimVPC, device.DimPortChannels, device.DimInterfaces} {
		sw.Coverage = sw.Coverage.With(d, evidence.StatusComplete)
	}
	sw.Config.VLANs[100] = device.VLAN{VNI: 10100}
	sw.Config.VPC = &device.VPCDomain{ID: 7, VirtualPeerLink: peer, VirtualPeerLinkSource: local}
	sw.Config.Interfaces["port-channel10"] = device.Interface{Kind: device.KindPortChannel, VPC: 10, Mode: fabric.PortTrunk, Layer2: true}
	sw.State.MACs = []device.MACEntry{{VLAN: 100, MAC: "0200.0000.0001", Port: "Po10"}}
	sw.State.PortChannels = []device.PortChannel{{Name: "Po10", Up: true, Members: []device.PortChannelMember{{Port: "Eth1/1", Bundled: true}}}}
	sw.State.VPC = &device.VPCStatus{DomainID: 7, PeerOK: true, KeepaliveOK: true, VirtualPeerLink: true, ConsistencyOK: true, PerVLANConsistent: true, Type2Consistent: true, Members: []device.VPCMember{{ID: 10, Port: "Po10", Up: true, Consistent: true, VLANs: "100"}}}
	sw.State.Interfaces = []device.InterfaceStatus{{Name: "port-channel10", Up: true}}
	return sw
}

func TestTwoDualHomedEndpoints(t *testing.T) {
	t.Parallel()
	const src, dst = "0200.0000.0001", "0200.0000.0002"
	a, b := dualLeaf("a", "192.0.2.1", "192.0.2.2"), dualLeaf("b", "192.0.2.2", "192.0.2.1")
	c, d := dualLeaf("c", "192.0.2.3", "192.0.2.4"), dualLeaf("d", "192.0.2.4", "192.0.2.3")
	for _, sw := range []*device.Switch{c, d} {
		sw.State.MACs[0].MAC = dst
		sw.Config.VPC.ID, sw.State.VPC.DomainID = 8, 8
	}
	r := endpoint.Region{Name: "r", Switches: []*device.Switch{a, b, c, d}, Peers: map[string]string{"a": "b", "b": "a", "c": "d", "d": "c"}}
	trace := func() Trace {
		t.Helper()
		f := Fabric{Index: endpoint.Build([]endpoint.Region{r}), Switches: r.Switches}
		tr, err := f.Trace(src, dst)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	got := trace()
	for _, step := range []string{"分支 a → c", "分支 a → d", "分支 b → c", "分支 b → d"} {
		if !slices.ContainsFunc(got.Hops, func(h Hop) bool { return h.Step == step }) {
			t.Fatalf("missing %s: %+v", step, got)
		}
	}
	slices.Reverse(r.Switches)
	if !reflect.DeepEqual(got, trace()) {
		t.Fatal("permutation changed branch order or result")
	}
}
