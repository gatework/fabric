package status

import (
	"net/netip"
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/evidence"
)

func TestVPCHealthCountsOnlyProvenDomains(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{Config: &device.Config{
		VPC:        &device.VPCDomain{ID: 1, VirtualPeerLink: "192.0.2.2", VirtualPeerLinkSource: "192.0.2.1"},
		Interfaces: map[string]device.Interface{"port-channel5": {Kind: device.KindPortChannel, PeerLink: true}},
	}}
	sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete)
	v := &device.VPCStatus{
		DomainID: 1, VirtualPeerLink: true, PeerOK: true, KeepaliveOK: true, ConsistencyOK: true,
		Type2Consistent: true, PerVLANConsistent: true, PeerLinks: []device.VPCLink{{Port: "Po5", Up: true}},
	}
	sw.State.VPC = v
	if got := vpc(sw, true); !got.Known || got.Up != 1 {
		t.Fatalf("healthy virtual domain: %+v", got)
	}
	sw.Config.Interfaces["port-channel10"] = device.Interface{VPC: 10}
	if got := vpc(sw, true); got.Known || got.Up != 0 {
		t.Fatalf("missing member reported as a healthy domain: %+v", got)
	}
	v.PerVLANConsistent = false
	if got := vpc(sw, true); !got.Known || got.Up != 0 {
		t.Fatalf("per-VLAN consistency failure lost: %+v", got)
	}
	v.PerVLANConsistent, v.PeerLinks = true, nil
	if got := vpc(sw, true); got.Known || got.Up != 0 {
		t.Fatalf("missing peer-link accepted: %+v", got)
	}
}

func TestPeerHealthCountsDistinctTargets(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{}
	target := device.NVEPeer{Peer: "192.0.2.2", Up: true}
	sw.State.NVEPeers = []device.NVEPeer{target, target}
	want := map[string]netip.Addr{"a": netip.MustParseAddr(target.Peer), "b": netip.MustParseAddr("192.0.2.3")}
	if got := nvePeers(sw, want, true); got.Up != 1 || got.Total != 2 {
		t.Fatal(got)
	}
}

func TestVPCMemberSummaryCountsOnlyObservedLegs(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{}
	sw.Name = "leaf"
	sw.Coverage = sw.Coverage.With(device.DimVPC, evidence.StatusComplete)
	v := &device.VPCStatus{DomainID: 1}
	sw.State.VPC = v
	for i := 1; i <= 150; i++ {
		v.Members = append(v.Members, device.VPCMember{ID: i, ViaPeer: true, Consistent: i <= 100, ConsistencyNA: i > 100})
	}
	v.Members = append(v.Members, device.VPCMember{ID: 151, ViaPeer: true}, device.VPCMember{ID: 152, Up: true, Consistent: true})
	rep := Build([]Input{{Name: "site", Switches: []*device.Switch{sw}}})
	want := VPCMemberSummary{Degraded: 150, DegradedNA: 50, Unhealthy: 1}
	if rep.VPCMembers != want || rep.Regions[0].Switches[0].VPCMembers != want {
		t.Fatalf("unexpected summary: %+v", rep)
	}
	sw.Coverage = sw.Coverage.With(device.DimVPC, evidence.StatusPartial)
	if got := vpcMembers(sw); got != (VPCMemberSummary{}) {
		t.Fatalf("partial rows cannot prove member counts: %+v", got)
	}
}

func TestNVEPeerHealthDistinguishesMissingDownAndUnknown(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{}
	sw.Name = "local"
	want := map[string]netip.Addr{
		"local": netip.MustParseAddr("192.0.2.1"), "anycast": netip.MustParseAddr("192.0.2.1"),
		"a": netip.MustParseAddr("192.0.2.2"), "b": netip.MustParseAddr("192.0.2.3"), "c": netip.MustParseAddr("192.0.2.4"),
	}
	sw.State.NVEPeers = []device.NVEPeer{
		{Peer: "192.0.2.2", State: "Down"}, {Peer: "192.0.2.3", State: "Up", Up: true}, {Peer: "192.0.2.99", State: "Down"},
	}
	if got := nvePeers(sw, want, true); got != (Ratio{Known: true, Total: 3, Up: 1, Down: 1, Missing: 1}) {
		t.Fatalf("complete evidence: %+v", got)
	}
	if got := nvePeers(sw, want, false); got != (Ratio{Total: 3, Up: 1, Down: 1}) {
		t.Fatalf("partial evidence manufactured missing peers or lost an explicit down: %+v", got)
	}
}
