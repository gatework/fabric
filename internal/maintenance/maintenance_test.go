package maintenance_test

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/maintenance"
	"github.com/gatework/fabric/internal/topology"
)

// pair builds a region of two spines and the vPC pair L1/L2. L1 has lost
// its uplink and its EVPN session to SPN2; it learns two MACs on vPC 10
// (port-channel10) and one on the orphan port Ethernet1/5.
func pair(keepalive bool) (*fabric.Region, topology.Audit, []*device.Switch) {
	r := &fabric.Region{Name: "r", Switches: []*fabric.Switch{
		{Name: "SPN1", Role: fabric.RoleSpine}, {Name: "SPN2", Role: fabric.RoleSpine},
		{Name: "L1", Role: fabric.RoleLeaf}, {Name: "L2", Role: fabric.RoleLeaf},
	}}
	ok, bad := topology.VerdictOK, topology.VerdictFail
	a := topology.Audit{
		Region: "r", Spines: []string{"SPN1", "SPN2"}, VTEPs: []string{"L1", "L2"},
		Uplinks: []topology.Uplinks{
			{Switch: "L1", Declared: 2, Healthy: 1, Spines: []string{"SPN1"}, Lost: []string{"SPN2"}, Redundancy: topology.RedundancySinglePath,
				BGP: []topology.Session{{Spine: "SPN1", Verdict: ok}, {Spine: "SPN2", Verdict: bad}}},
			{Switch: "L2", Declared: 2, Healthy: 2, Spines: []string{"SPN1", "SPN2"}, Redundancy: topology.RedundancyFull,
				BGP: []topology.Session{{Spine: "SPN1", Verdict: ok}, {Spine: "SPN2", Verdict: ok}}},
		},
		VPCPairs: []topology.VPCPair{{Domain: 1, Switches: [2]string{"L1", "L2"}}},
	}
	full := func(sw *device.Switch, dims ...evidence.Dimension) {
		for _, d := range dims {
			sw.Coverage = sw.Coverage.With(d, evidence.StatusComplete)
		}
	}
	l1 := &device.Switch{Name: "L1", Role: fabric.RoleLeaf}
	l1.Config = &device.Config{Interfaces: map[string]device.Interface{
		"port-channel10": {Name: "port-channel10", Kind: device.KindPortChannel, VPC: 10, Description: "DB-01", Layer2: true, Mode: fabric.PortTrunk},
		"Ethernet1/5":    {Name: "Ethernet1/5", Kind: device.KindEthernet, Description: "LAB"},
	}}
	l1.State.PortChannels = []device.PortChannel{{Group: 10, Name: "Po10", Up: true, Members: []device.PortChannelMember{{Port: "Eth1/1", Bundled: true}}}}
	l1.State.MACs = []device.MACEntry{
		{VLAN: 100, MAC: "5254.0000.0001", Port: "Eth1/1"},
		{VLAN: 100, MAC: "5254.0000.0002", Port: "Po10"},
		{VLAN: 200, MAC: "5254.0000.0003", Port: "Eth1/5"},
		{VLAN: 200, MAC: "5254.0000.0004", Port: "Eth1/6", PeerLearned: true},
		{VLAN: 100, MAC: "5254.0000.0009", Port: "nve1(10.0.0.2)", RemoteVTEP: "10.0.0.2"},
	}
	l1.State.MACIPs = []device.MACIPRoute{{Topology: "200", MAC: "5254.0000.0003", IP: "10.2.0.3", NextHops: []string{"Local"}}, {Topology: "300", MAC: "5254.0000.0003", IP: "10.3.0.3", NextHops: []string{"Local"}}}
	full(l1, device.DimConfig, device.DimMACs, device.DimPortChannels)
	l2 := &device.Switch{Name: "L2", Role: fabric.RoleLeaf}
	l2.State.VPC = &device.VPCStatus{DomainID: 1, PeerOK: true, KeepaliveOK: keepalive, KeepaliveStatus: "peer is not reachable", ConsistencyOK: true,
		PerVLANConsistent: true, Type2Consistent: true, VirtualPeerLink: true, Members: []device.VPCMember{{ID: 10, Port: "Po10", Consistent: true, Up: true, VLANs: "100-101"}}}
	l1.Config.VPC = &device.VPCDomain{ID: 1, VirtualPeerLink: "192.0.2.2", VirtualPeerLinkSource: "192.0.2.1"}
	l1.Config.VLANs = map[fabric.VLAN]device.VLAN{100: {VNI: 10100}}
	l2.Config = l1.Config.Clone()
	l2.Config.VPC.VirtualPeerLink, l2.Config.VPC.VirtualPeerLinkSource = "192.0.2.1", "192.0.2.2"
	l2.State.PortChannels = slices.Clone(l1.State.PortChannels)
	v := *l2.State.VPC
	v.Members = slices.Clone(v.Members)
	v.KeepaliveOK = true
	l1.State.VPC = &v
	full(l1, device.DimVPC)
	full(l2, device.DimConfig, device.DimVPC, device.DimPortChannels)
	return r, a, []*device.Switch{l1, l2}
}

func TestSpineThatIsTheLastPathIsBlocked(t *testing.T) {
	t.Parallel()
	r, a, sws := pairWithVNI(true)
	rep, err := maintenance.Assess(r, a, sws, "SPN1")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != maintenance.VerdictBlocked || !slices.Equal(rep.Isolated, []string{"L1"}) || !slices.Equal(rep.OverlayOnly, []string{"L1"}) || !slices.Equal(rep.Degraded, []string{"L2"}) {
		t.Fatalf("SPN1 = %+v", rep)
	}
	rep, _ = maintenance.Assess(r, a, sws, "SPN2")
	if rep.Verdict != maintenance.VerdictRisky || len(rep.Isolated) != 0 || !slices.Equal(rep.Degraded, []string{"L2"}) {
		t.Fatalf("SPN2 = %+v", rep)
	}
}

func pairWithVNI(keepalive bool) (*fabric.Region, topology.Audit, []*device.Switch) {
	r, a, sws := pair(keepalive)
	for _, sw := range sws {
		sw.Coverage = sw.Coverage.With(device.DimNVEVNIs, evidence.StatusComplete)
		sw.State.NVEVNIs = []device.NVEVNI{{VNI: 10100, Layer: "L2", Domain: "100", State: "Up", Up: true}}
	}
	return r, a, sws
}

func TestLeafSplitsSingleAndDualHomedEndpoints(t *testing.T) {
	t.Parallel()
	r, a, sws := pairWithVNI(true)
	rep, err := maintenance.Assess(r, a, sws, "L1")
	if err != nil {
		t.Fatal(err)
	}
	single, dual := rep.Endpoints()
	if rep.Verdict != maintenance.VerdictRisky || single != 1 || dual != 2 || rep.Peer != "L2" {
		t.Fatalf("L1 = %+v", rep)
	}
	if p := rep.SingleHomed[0]; p.Name != "Ethernet1/5" || p.Description != "LAB" || !slices.Equal(p.IPs, []string{"10.2.0.3"}) {
		t.Errorf("single-homed = %+v", p)
	}
	if p := rep.DualHomed[0]; p.Name != "port-channel10" || p.VPC != 10 {
		t.Errorf("dual-homed = %+v", p)
	}
}

func TestLeafWhosePeerCannotCarryIsBlocked(t *testing.T) {
	t.Parallel()
	r, a, sws := pairWithVNI(false)
	rep, _ := maintenance.Assess(r, a, sws, "L1")
	if rep.Verdict != maintenance.VerdictBlocked || len(rep.PeerIssues) == 0 {
		t.Fatalf("L1 with a broken peer = %+v", rep)
	}
}

func TestForwardedMemberCannotProveTakeoverOrInterruption(t *testing.T) {
	t.Parallel()
	r, a, sws := pairWithVNI(true)
	m := &sws[1].State.VPC.Members[0]
	m.Up, m.ViaPeer = false, true
	rep, err := maintenance.Assess(r, a, sws, "L1")
	single, dual := rep.Endpoints()
	if err != nil || rep.Verdict != maintenance.VerdictBlocked || single != 1 || dual != 0 {
		t.Fatalf("forwarded leg classified incorrectly: %+v %v", rep, err)
	}
}

func TestMissingEvidenceIsNotReady(t *testing.T) {
	t.Parallel()
	r, a, sws := pairWithVNI(true)
	sws[0].Coverage = evidence.Coverage{}
	rep, _ := maintenance.Assess(r, a, sws, "L1")
	if rep.Verdict != maintenance.VerdictUnknown || len(rep.Missing) == 0 {
		t.Fatalf("L1 without evidence = %+v", rep)
	}
	if _, err := maintenance.Assess(r, a, sws, "NOPE"); !errors.Is(err, maintenance.ErrUnknownSwitch) {
		t.Errorf("unknown switch: %v", err)
	}
}

func ExampleAssess() {
	r, a, sws := pairWithVNI(true)
	rep, _ := maintenance.Assess(r, a, sws, "SPN1")
	fmt.Println(rep.Verdict, rep.Isolated)
	// Output: 不可维护 [L1]
}

// borders builds two borders with the same VRF default route. B1 peers
// with the core over Ethernet1/54. B2 has, as configured by kind, its own
// core adjacency, an external link up without adjacency, or no external
// link at all (its only peer outside the underlay is B1).
func borders(kind string) (*fabric.Region, topology.Audit, []*device.Switch) {
	r := &fabric.Region{Name: "r", Underlay: &fabric.Underlay{OSPFProcess: "10"}, Switches: []*fabric.Switch{
		{Name: "B1", Role: fabric.RoleBorder, RouterID: fabric.Addr{Addr: netip.MustParseAddr("10.0.0.1")}},
		{Name: "B2", Role: fabric.RoleBorder, RouterID: fabric.Addr{Addr: netip.MustParseAddr("10.0.0.2")}},
	}}
	route := map[string]device.VRF{"VXLAN": {VNI: 20000, Routes: []device.StaticRoute{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), NextHop: "192.0.2.1", NextHopVRF: "default"}}}}
	mk := func(name string, neighbors []device.OSPFNeighbor, ifs map[string]device.Interface, ports []device.InterfaceStatus) *device.Switch {
		sw := &device.Switch{Name: name, Role: fabric.RoleBorder}
		sw.Config = &device.Config{VRFs: route, Interfaces: ifs}
		sw.State.OSPF, sw.State.Interfaces = neighbors, ports
		for _, d := range []evidence.Dimension{device.DimConfig, device.DimOSPF, device.DimInterfaces, device.DimMACs} {
			sw.Coverage = sw.Coverage.With(d, evidence.StatusComplete)
		}
		return sw
	}
	core := device.OSPFNeighbor{Process: "1", RouterID: "198.51.100.1", Interface: "Eth1/54", Full: true}
	b1 := mk("B1", []device.OSPFNeighbor{core, {Process: "1", RouterID: "10.0.0.2", Interface: "Po10", Full: true}}, nil, nil)
	toB1 := device.OSPFNeighbor{Process: "1", RouterID: "10.0.0.1", Interface: "Po10", Full: true}
	var b2 *device.Switch
	switch kind {
	case "own":
		b2 = mk("B2", []device.OSPFNeighbor{toB1, core}, nil, nil)
	case "standby":
		ifs := map[string]device.Interface{"Ethernet1/54": {Name: "Ethernet1/54", Kind: device.KindEthernet,
			Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.6/30")}, OSPF: &device.InterfaceOSPF{Process: "1", Area: "0"}}}
		b2 = mk("B2", []device.OSPFNeighbor{toB1}, ifs, []device.InterfaceStatus{{Name: "Eth1/54", Up: true, Status: "up"}})
	default:
		b2 = mk("B2", []device.OSPFNeighbor{toB1}, nil, nil)
	}
	return r, topology.Audit{Region: "r"}, []*device.Switch{b1, b2}
}

func TestBorderExitBackups(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind string
		want maintenance.Verdict
	}{{"own", maintenance.VerdictRisky}, {"standby", maintenance.VerdictRisky}, {"through", maintenance.VerdictBlocked}} {
		r, a, sws := borders(tc.kind)
		rep, err := maintenance.Assess(r, a, sws, "B1")
		if err != nil {
			t.Fatal(err)
		}
		if rep.Verdict != tc.want || len(rep.Exits) != 1 {
			t.Errorf("%s: verdict %s, exits %+v, blockers %v, risks %v", tc.kind, rep.Verdict, rep.Exits, rep.Blockers, rep.Risks)
			continue
		}
		e := rep.Exits[0]
		switch tc.kind {
		case "own":
			if !slices.Equal(e.Also, []string{"B2"}) {
				t.Errorf("own: %+v", e)
			}
		case "standby":
			if !slices.Equal(e.Standby, []string{"B2"}) {
				t.Errorf("standby: %+v", e)
			}
		default:
			if !slices.Equal(e.Through, []string{"B2"}) {
				t.Errorf("through: %+v", e)
			}
		}
	}
}

func TestSpineWithUnknownPathsCannotBeCleared(t *testing.T) {
	t.Parallel()
	r, a, sws := pairWithVNI(true)
	a.Uplinks = []topology.Uplinks{{Switch: "L1", Declared: 2, Redundancy: topology.RedundancyUnknown}}
	rep, err := maintenance.Assess(r, a, sws, "SPN1")
	if err != nil || rep.Verdict != maintenance.VerdictUnknown || len(rep.Missing) == 0 {
		t.Fatalf("incomplete maintenance assessment: %+v %v", rep, err)
	}
}

func TestUnknownOSPFDoesNotProveAnIndependentExit(t *testing.T) {
	t.Parallel()
	r, a, sws := borders("own")
	sws[1].Coverage = sws[1].Coverage.With(device.DimOSPF, evidence.StatusPartial)
	rep, err := maintenance.Assess(r, a, sws, "B1")
	if err != nil || rep.Verdict != maintenance.VerdictUnknown || len(rep.Missing) == 0 || len(rep.Exits) != 1 || len(rep.Exits[0].Also) != 0 {
		t.Fatalf("uncertain path: %+v, %v", rep, err)
	}
}

func TestExternalNeighborInUnrelatedVRFDoesNotProtectExit(t *testing.T) {
	t.Parallel()
	r, a, sws := borders("own")
	sws[1].State.OSPF[1].VRF = "unrelated"
	rep, err := maintenance.Assess(r, a, sws, "B1")
	if err != nil || rep.Verdict != maintenance.VerdictBlocked || len(rep.Exits) != 1 || len(rep.Exits[0].Also) != 0 {
		t.Fatalf("wrong VRF accepted as backup: %+v, %v", rep, err)
	}
}

func TestFailClosedOnUnprovedPeer(t *testing.T) {
	t.Parallel()
	for _, damage := range []func(*device.Switch){
		func(sw *device.Switch) { sw.State.VPC.DomainID = 2 },
		func(sw *device.Switch) { sw.State.VPC.Members[0].Consistent = false },
		func(sw *device.Switch) { sw.State.PortChannels[0].Members[0].Bundled = false },
	} {
		r, a, sws := pairWithVNI(true)
		damage(sws[1])
		rep, err := maintenance.Assess(r, a, sws, "L1")
		if err != nil || rep.Verdict != maintenance.VerdictBlocked || len(rep.DualHomed) != 0 {
			t.Fatalf("unproved takeover %+v %v", rep, err)
		}
	}
}

func TestTakeoverRequiresActiveVLANsOnBothLegs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		leg   int
		vlans string
		want  maintenance.Verdict
	}{
		{"peer missing active list", 1, "", maintenance.VerdictUnknown},
		{"local malformed list", 0, "100-xyz", maintenance.VerdictUnknown},
		{"peer VLAN missing", 1, "200", maintenance.VerdictBlocked},
		{"local VLAN missing", 0, "1-99,101-110", maintenance.VerdictBlocked},
		{"peer carries VLAN", 1, "1-101,200", maintenance.VerdictRisky},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, a, sws := pairWithVNI(true)
			sws[tc.leg].State.VPC.Members[0].VLANs = tc.vlans
			rep, err := maintenance.Assess(r, a, sws, "L1")
			if err != nil || rep.Verdict != tc.want || (len(rep.DualHomed) != 0) != (tc.want == maintenance.VerdictRisky) {
				t.Fatalf("takeover %+v: %v", rep, err)
			}
		})
	}
}

func TestTakeoverRequiresMatchingSegment(t *testing.T) {
	t.Parallel()
	r, a, sws := pairWithVNI(true)
	sws[1].Config.VLANs[100] = device.VLAN{VNI: 10200}
	rep, err := maintenance.Assess(r, a, sws, "L1")
	if err != nil || rep.Verdict != maintenance.VerdictBlocked || len(rep.DualHomed) > 0 {
		t.Fatalf("wrong VNI accepted for takeover: %+v, %v", rep, err)
	}
}

func TestStandbyRequiresOperationalBinding(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		change func(*device.NVEVNI)
		want   maintenance.Verdict
	}{
		{"up", func(*device.NVEVNI) {}, maintenance.VerdictRisky},
		{"down", func(v *device.NVEVNI) { v.State = "Down"; v.Up = false }, maintenance.VerdictBlocked},
		{"unknown", func(v *device.NVEVNI) { v.State = "" }, maintenance.VerdictUnknown},
		{"domain", func(v *device.NVEVNI) { v.Domain = "101" }, maintenance.VerdictBlocked},
		{"layer", func(v *device.NVEVNI) { v.Layer = "L3"; v.Domain = "PROD" }, maintenance.VerdictBlocked},
		{"number", func(v *device.NVEVNI) { v.VNI++ }, maintenance.VerdictBlocked},
		{"missing", nil, maintenance.VerdictUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, a, sws := pair(true)
			if tt.change != nil {
				r, a, sws = pairWithVNI(true)
				tt.change(&sws[1].State.NVEVNIs[0])
			}
			rep, err := maintenance.Assess(r, a, sws, "L1")
			if err != nil || rep.Verdict != tt.want || len(rep.Takeover) != 1 || (len(rep.DualHomed) > 0) != (tt.want == maintenance.VerdictRisky) {
				t.Fatalf("standby %+v %v", rep, err)
			}
		})
	}
}

func TestTakeoverRequiresMatchingRoutingOwner(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		domain, state string
		want          maintenance.Verdict
	}{
		{"PROD", "Up", maintenance.VerdictRisky},
		{"OTHER", "Up", maintenance.VerdictBlocked},
		{"PROD", "Down", maintenance.VerdictBlocked},
		{"", "", maintenance.VerdictBlocked},
	} {
		r, a, sws := pairWithVNI(true)
		for _, sw := range sws {
			sw.Config.Interfaces["Vlan100"] = device.Interface{VRF: "PROD"}
			sw.Config.VRFs = map[string]device.VRF{"PROD": {VNI: 50000}}
		}
		if tc.domain != "" {
			sws[1].State.NVEVNIs = append(sws[1].State.NVEVNIs, device.NVEVNI{VNI: 50000, Layer: "L3", Domain: tc.domain, State: tc.state, Up: tc.state == "Up"})
		}
		rep, err := maintenance.Assess(r, a, sws, "L1")
		if err != nil || rep.Verdict != tc.want || len(rep.Takeover) != 2 || rep.Takeover[1].VRF != "PROD" {
			t.Fatalf("domain=%q state=%q standby %+v %v", tc.domain, tc.state, rep, err)
		}
	}
}

func TestMissingVirtualSourceCannotProveTakeover(t *testing.T) {
	t.Parallel()
	r, a, sws := pairWithVNI(true)
	sws[1].Config.VPC.VirtualPeerLinkSource = ""
	rep, err := maintenance.Assess(r, a, sws, "L1")
	_, dual := rep.Endpoints()
	if err != nil || rep.Verdict != maintenance.VerdictUnknown || dual != 0 || len(rep.Missing) == 0 {
		t.Fatalf("unverified takeover verdict %v dual %d missing %v err %v", rep.Verdict, dual, rep.Missing, err)
	}
}

func TestMaintenancePeerConsistency(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*device.Switch)
		want maintenance.Verdict
	}{
		{"different endpoints", func(s *device.Switch) { s.Config.VPC.VirtualPeerLink = "192.0.2.9" }, maintenance.VerdictBlocked},
		{"missing binding", func(s *device.Switch) { s.Config.Interfaces["port-channel13"] = device.Interface{VPC: 13} }, maintenance.VerdictUnknown},
		{"missing binding and down member", func(s *device.Switch) {
			s.Config.Interfaces["port-channel13"] = device.Interface{VPC: 13}
			s.State.VPC.Members[0].Up = false
		}, maintenance.VerdictBlocked},
		{"missing endpoint and inconsistent member", func(s *device.Switch) {
			s.Config.VPC.VirtualPeerLinkSource = ""
			s.State.VPC.Members[0].Consistent = false
		}, maintenance.VerdictBlocked},
		{"missing endpoint", func(s *device.Switch) { s.Config.VPC.VirtualPeerLinkSource = "" }, maintenance.VerdictUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, a, sws := pairWithVNI(true)
			tc.edit(sws[1])
			rep, err := maintenance.Assess(r, a, sws, "L1")
			if err != nil {
				t.Fatal(err)
			}
			_, dual := rep.Endpoints()
			if rep.Verdict != tc.want || dual != 0 {
				t.Errorf("got verdict %s, dual=%d, blockers=%v, missing=%v; want %s, dual=0", rep.Verdict, dual, rep.Blockers, rep.Missing, tc.want)
			}
		})
	}
}

func TestKnownMemberFailureBlocksWithNoLearnedHosts(t *testing.T) {
	t.Parallel()
	r, a, sws := pairWithVNI(true)
	sws[0].State.MACs = nil
	sws[1].Config.Interfaces["port-channel13"] = device.Interface{VPC: 13}
	sws[1].State.VPC.Members[0].Up = false
	rep, err := maintenance.Assess(r, a, sws, "L1")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != maintenance.VerdictBlocked || len(rep.Blockers) == 0 || len(rep.Missing) == 0 {
		t.Errorf("verdict=%s blockers=%v missing=%v", rep.Verdict, rep.Blockers, rep.Missing)
	}
}

func TestPhysicalPeerLinkAndMemberEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*device.VPCStatus)
		want maintenance.Verdict
	}{
		{"up", func(*device.VPCStatus) {}, maintenance.VerdictRisky},
		{"missing link", func(v *device.VPCStatus) { v.PeerLinks = nil }, maintenance.VerdictUnknown},
		{"missing member", func(v *device.VPCStatus) { v.Members = nil }, maintenance.VerdictUnknown},
		{"missing link and down member", func(v *device.VPCStatus) {
			v.PeerLinks = nil
			v.Members[0].Up = false
		}, maintenance.VerdictBlocked},
		{"missing link VLANs and excluded member VLAN", func(v *device.VPCStatus) {
			v.PeerLinks[0].VLANs = ""
			v.Members[0].VLANs = "200"
		}, maintenance.VerdictBlocked},
		{"missing member and excluded link VLAN", func(v *device.VPCStatus) {
			v.Members = nil
			v.PeerLinks[0].VLANs = "200"
		}, maintenance.VerdictBlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, a, sws := pairWithVNI(true)
			for _, sw := range sws {
				sw.Config.VPC = &device.VPCDomain{ID: 1}
				sw.Config.Interfaces["port-channel20"] = device.Interface{PeerLink: true}
				sw.State.VPC.VirtualPeerLink = false
				sw.State.VPC.PeerLinks = []device.VPCLink{{Port: "Po20", Up: true, VLANs: "100"}}
			}
			tc.edit(sws[1].State.VPC)
			rep, err := maintenance.Assess(r, a, sws, "L1")
			if err != nil {
				t.Fatal(err)
			}
			if rep.Verdict != tc.want || (len(rep.DualHomed) > 0) != (tc.want == maintenance.VerdictRisky) {
				t.Errorf("got %s dual=%d blockers=%v missing=%v, want %s", rep.Verdict, len(rep.DualHomed), rep.Blockers, rep.Missing, tc.want)
			}
		})
	}
}
