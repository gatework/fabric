package observation_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/evidence"
)

func observedLeaf() *device.Switch {
	sw := &device.Switch{
		Identity: device.Identity{Region: "west", Role: fabric.RoleLeaf, Name: "leaf", Mgmt: netip.MustParseAddr("192.0.2.8")},
		Config: &device.Config{Hostname: "leaf", NVE: &device.NVE{}, VLANs: map[fabric.VLAN]device.VLAN{100: {VNI: 10100}},
			Interfaces: map[string]device.Interface{"Vlan100": {VRF: "red"}, "port-channel3": {Kind: device.KindPortChannel}}},
		State: device.State{
			NVEVNIs:      []device.NVEVNI{{Layer: "L2", VNI: 10100, Domain: "100", Up: true}},
			NVEPeers:     []device.NVEPeer{{Peer: "192.0.2.2", Up: true}},
			Interfaces:   []device.InterfaceStatus{{Name: "Ethernet1/1", Up: true}},
			PortChannels: []device.PortChannel{{Name: "Po3", Up: true, Members: []device.PortChannelMember{{Port: "Eth1/1", Bundled: true}, {Port: "Eth1/2"}}}},
		},
	}
	for _, dim := range device.Dimensions() {
		sw.Coverage = sw.Coverage.With(dim, evidence.StatusComplete)
	}
	return sw
}

func TestLocateRegionalEvidence(t *testing.T) {
	t.Parallel()
	const mac = "0050.56bf.12ab"
	sw := observedLeaf()
	sw.State.MACs = []device.MACEntry{{VLAN: 100, MAC: mac, Port: "Po3"}, {VLAN: 100, MAC: mac, Port: "Eth1/2", PeerLearned: true}}
	sw.State.MACIPs = []device.MACIPRoute{{MAC: mac, IP: "192.0.2.20", Topology: "100", Producer: "Local", NextHops: []string{"192.0.2.7", "192.0.2.6"}}}
	other := *sw
	other.Region = "east"
	other.Coverage = other.Coverage.With(device.DimMACIPs, evidence.StatusFailed)
	q := observation.EndpointQuery{MAC: mac}
	got, err := observation.Locate(t.Context(), []*device.Switch{sw, &other}, q)
	if err != nil || len(got.Matches) != 6 || len(got.Missing) != 1 || got.Missing[0].Device.Region != "east" {
		t.Fatalf("locate %+v/%v", got, err)
	}
	var local, peer, hops int
	for _, r := range got.Matches {
		if r.VRF != "red" || r.VNI != 10100 || r.VLAN != 100 {
			t.Fatalf("scope lost %+v", r)
		}
		switch {
		case r.PeerLearned:
			if r.Local || r.Port != "" {
				t.Fatalf("peer promoted to local: %+v", r)
			}
			peer++
		case r.Local:
			if r.Bundle != "port-channel3" || !slices.Equal(r.Members, []string{"Ethernet1/1"}) {
				t.Fatalf("wrong bundle: %+v", r)
			}
			local++
		case r.Remote.IsValid():
			if r.Device.Region != "west" || r.Port != "" {
				t.Fatalf("foreign hop %+v", r)
			}
			hops++
		}
	}
	if local != 2 || peer != 2 || hops != 2 {
		t.Fatal("missing next hop, peer or attachment")
	}
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	ip, err := observation.Locate(t.Context(), []*device.Switch{sw}, observation.EndpointQuery{Prefix: prefix, VRF: "blue"})
	if err != nil || len(ip.Matches) != 0 {
		t.Fatalf("foreign VRF matched: %+v %v", ip, err)
	}
	sw.State.NVEVNIs[0].VNI = 12345
	ip, err = observation.Locate(t.Context(), []*device.Switch{sw}, observation.EndpointQuery{Prefix: prefix})
	if err != nil || len(ip.Matches) != 2 || !ip.Matches[0].Conflict || ip.Matches[0].Status.Complete() || ip.Matches[0].VNI != 0 {
		t.Fatalf("conflict hidden: %+v %v", ip, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := observation.Locate(ctx, []*device.Switch{sw}, q); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}

func TestAssessMembersMissingRole(t *testing.T) {
	t.Parallel()
	sw := observedLeaf()
	for _, role := range []fabric.Role{fabric.RoleOOB, fabric.RoleLeaf} {
		absent := device.Identity{Mgmt: netip.MustParseAddr("192.0.2.9"), Name: "other", Role: role, Region: "west"}
		rep, err := observation.AssessMembers(t.Context(), "west", []device.Identity{sw.Identity, absent}, []*device.Switch{sw})
		if err != nil || !rep.Incomplete() || len(rep.Switches[absent.Key()].Rules) == 0 {
			t.Fatalf("missing member not accounted for: %v", err)
		}
		found := false
		for _, rule := range rep.Fabrics["west"].Rules {
			if rule.Rule == "fabric.vlan_vni_mapping" {
				found = true
				if (rule.State == assess.RuleSkipped) != (role == fabric.RoleLeaf) {
					t.Fatalf("scope %s: %+v", role, rule)
				}
			}
		}
		if !found {
			t.Fatal("mapping rule missing")
		}
	}
	if _, err := observation.AssessMembers(t.Context(), "east", []device.Identity{sw.Identity}, nil); err == nil {
		t.Fatal("foreign region accepted")
	}
}

func TestHealthGateRequiresCoverageAndLiveVNI(t *testing.T) {
	t.Parallel()
	before, after := observedLeaf(), observedLeaf()
	if lost, err := observation.VerifyHealth(before, after, 10100, 100); err != nil || len(lost) != 0 {
		t.Fatalf("healthy: %v %v", lost, err)
	}
	after.State.PortChannels[0].Up = false
	if lost, err := observation.VerifyHealth(before, after, 10100, 100); err != nil || len(lost) != 1 {
		t.Fatalf("down bundle with members retained: %v %v", lost, err)
	}
	after.State.NVEPeers = nil
	after.State.NVEVNIs[0].Domain = "101"
	after.State.PortChannels = nil
	after.State.Interfaces = nil
	if lost, err := observation.VerifyHealth(before, after, 10100, 100); err != nil || len(lost) != 5 {
		t.Fatalf("lost: %v %v", lost, err)
	}
	after.Coverage = after.Coverage.With(device.DimInterfaces, evidence.StatusPartial)
	if _, err := observation.VerifyHealth(before, after, 10100, 100); err == nil {
		t.Fatal("allowed missing interface evidence")
	}
	before.Config.VPC = &device.VPCDomain{ID: 3}
	before.State.VPC = &device.VPCStatus{DomainID: 3, PeerOK: true, KeepaliveOK: true}
	if _, err := observation.VerifyHealth(before, nil, 10100, 100); err == nil {
		t.Fatal("allowed unknown vPC consistency")
	}
}

func TestBridgeDomainsRejectsCompetingVLANs(t *testing.T) {
	t.Parallel()
	sw := observedLeaf()
	sw.State.NVEVNIs[0].Domain = "101"
	domains := observation.BridgeDomains(sw)
	for _, vlan := range []fabric.VLAN{100, 101} {
		if d := domains[vlan]; !d.Conflict || d.VNI != 0 || d.VRF != "" {
			t.Fatalf("ambiguous VLAN %s: %+v", vlan, d)
		}
	}
}

func TestPeerLearnedMACDoesNotBecomeALocalIP(t *testing.T) {
	t.Parallel()
	a, b := observedLeaf(), observedLeaf()
	b.Mgmt = netip.MustParseAddr("192.0.2.9")
	a.Config.VPC = &device.VPCDomain{ID: 10, KeepaliveDest: b.Mgmt.String()}
	b.Config.VPC = &device.VPCDomain{ID: 10, KeepaliveDest: a.Mgmt.String()}
	const mac = "5254.00aa.0002"
	a.State.MACs = []device.MACEntry{{VLAN: 100, MAC: mac, Port: "Po10", PeerLearned: true}}
	a.State.MACIPs = []device.MACIPRoute{{Topology: "100", MAC: mac, IP: "192.0.2.21", Producer: "HMM", NextHops: []string{"Local"}}}
	q := observation.EndpointQuery{Prefix: netip.MustParsePrefix("192.0.2.21/32")}
	got, err := observation.Locate(t.Context(), []*device.Switch{a, b}, q)
	if err != nil || len(got.Matches) != 1 {
		t.Fatalf("peer lookup %+v/%v", got, err)
	}
	m := got.Matches[0]
	if m.Local || !m.PeerLearned || m.Port != "" || !slices.Equal(m.Owners, []string{b.Mgmt.String()}) {
		t.Fatalf("unproven attachment: %+v", m)
	}
}

func TestLocateDoesNotCertifyTwoDifferentLocalPorts(t *testing.T) {
	t.Parallel()
	sw := observedLeaf()
	const mac = "5254.00aa.0003"
	sw.State.MACs = []device.MACEntry{{VLAN: 100, MAC: mac, Port: "Ethernet1/1"}}
	sw.State.L2Routes = []device.L2Route{{Topology: "100", MAC: mac, Producer: "Local", NextHops: []string{"Po3"}}}
	lookup := func(conflict bool) {
		t.Helper()
		got, err := observation.Locate(t.Context(), []*device.Switch{sw}, observation.EndpointQuery{MAC: mac})
		if err != nil || len(got.Matches) != 2 {
			t.Fatalf("local observations %+v/%v", got, err)
		}
		for _, m := range got.Matches {
			if m.Conflict != conflict || m.Status.Complete() == conflict {
				t.Fatalf("conflict=%v, got %+v", conflict, m)
			}
		}
	}
	lookup(false)
	sw.State.MACs[0].Port = "Ethernet1/2"
	lookup(true)
}
