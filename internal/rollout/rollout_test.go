package rollout_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/rollout"
)

func members() []rollout.Member {
	return []rollout.Member{
		{Name: "a-spn1", Region: "a", Role: fabric.RoleSpine},
		{Name: "a-bdr1", Region: "a", Role: fabric.RoleBorder},
		{Name: "a-lef1", Region: "a", Role: fabric.RoleLeaf, VPCPeer: "a-lef2"},
		{Name: "a-lef2", Region: "a", Role: fabric.RoleLeaf, VPCPeer: "a-lef1"},
		{Name: "a-lef3", Region: "a", Role: fabric.RoleLeaf},
		{Name: "a-lef4", Region: "a", Role: fabric.RoleLeaf, VPCPeer: "a-lef5"},
		{Name: "a-lef5", Region: "a", Role: fabric.RoleLeaf, VPCPeer: "a-lef4"},
		{Name: "b-lef1", Region: "b", Role: fabric.RoleLeaf},
	}
}

func TestSchedule(t *testing.T) {
	t.Parallel()
	waves := rollout.Schedule(members(), rollout.Strategy{WaveSize: 2})
	if err := rollout.Validate(waves); err != nil {
		t.Fatal(err)
	}
	var got [][]string
	for _, w := range waves {
		var names []string
		for _, m := range w.Switches {
			names = append(names, m.Name)
		}
		got = append(got, names)
	}
	want := [][]string{{"a-lef3"}, {"a-lef1", "a-lef4"}, {"a-lef2", "a-lef5"}, {"b-lef1"}, {"a-bdr1"}, {"a-spn1"}}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("waves = %v\nwant %v", got, want)
	}
}

func TestValidateRejectsPeersTogether(t *testing.T) {
	t.Parallel()
	ms := members()
	w := []rollout.Wave{{Index: 1, Switches: []rollout.Member{ms[2], ms[3]}}}
	if rollout.Validate(w) == nil {
		t.Fatal("vpc peers in one wave accepted")
	}
}

func TestGate(t *testing.T) {
	t.Parallel()
	before := device.State{
		NVEPeers: []device.NVEPeer{{Peer: "10.0.1.1", Up: true}, {Peer: "10.0.1.2", Up: true}},
		BGP:      device.BGPSummary{Neighbors: []device.BGPNeighbor{{Address: "10.0.0.1", Established: true}}},
		VPC:      &device.VPCStatus{PeerOK: true, KeepaliveOK: true},
	}
	after := before
	after.NVEPeers = before.NVEPeers[:1]
	after.VPC = &device.VPCStatus{PeerOK: false, KeepaliveOK: true}
	lost := rollout.Gate(rollout.HealthOf(before), rollout.HealthOf(after))
	if !slices.Equal(lost, []string{"nve peer 10.0.1.2 lost", "vpc peer lost"}) {
		t.Errorf("lost = %v", lost)
	}
	if got := rollout.Gate(rollout.HealthOf(before), rollout.HealthOf(before)); len(got) != 0 {
		t.Errorf("healthy gate = %v", got)
	}
}

func TestGateKeepsParallelLinksAndServicesDistinct(t *testing.T) {
	t.Parallel()
	before := device.State{
		OSPF: []device.OSPFNeighbor{
			{Process: "1", VRF: "default", RouterID: "192.0.2.1", Interface: "Eth1/1", Full: true},
			{Process: "1", VRF: "default", RouterID: "192.0.2.1", Interface: "Eth1/2", Full: true},
		},
		NVEVNIs: []device.NVEVNI{{VNI: 10100, Layer: "L2", Domain: "100", Up: true}},
		VPC: &device.VPCStatus{
			PeerOK: true, KeepaliveOK: true, PerVLANConsistent: true,
			Members: []device.VPCMember{{ID: 42, Port: "port-channel42", Up: true, Consistent: true}},
		},
		PortChannels: []device.PortChannel{{
			Name: "port-channel42", Members: []device.PortChannelMember{{Port: "Ethernet1/3", Bundled: true}},
		}},
	}
	after := device.State{OSPF: before.OSPF[:1], VPC: &device.VPCStatus{PeerOK: true, KeepaliveOK: true}}
	got := rollout.Gate(rollout.HealthOf(before), rollout.HealthOf(after))
	want := []string{
		"bundle member port-channel42/Ethernet1/3 lost", "vni 10100 L2 [100] lost",
		"ospf neighbor " + before.OSPF[1].Key() + " lost",
		"vpc consistency 42/port-channel42 lost", "vpc member 42/port-channel42 lost", "vpc per-VLAN consistency lost",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("service losses = %v, want %v", got, want)
	}
}

func TestReviewedServiceTransition(t *testing.T) {
	t.Parallel()
	before, after := device.NewConfig(), device.NewConfig()
	after.NVE = &device.NVE{Members: map[fabric.VNI]device.NVEMember{10100: {}, 50000: {AssociateVRF: true}}}
	after.VLANs[100] = device.VLAN{VNI: 10100}
	after.VRFs["PROD"] = device.VRF{VNI: 50000}
	after.BGP = &device.BGP{Neighbors: map[string]device.BGPPeer{"10.0.0.1": {}, "10.1.0.0/24": {}}}
	gain, err := rollout.Between(before, after)
	if err != nil {
		t.Fatal(err)
	}
	loss, err := rollout.Between(after, before)
	if err != nil {
		t.Fatal(err)
	}
	good := rollout.Health{
		VNIs:        []rollout.Service{{VNI: 10100, Layer: "L2", Domain: "100"}, {VNI: 50000, Layer: "L3", Domain: "PROD"}},
		BGPSessions: []string{"10.0.0.1"},
	}
	if issues := gain.Check(rollout.Health{}, good); len(issues) > 0 {
		t.Fatalf("healthy activation: %v", issues)
	}
	if issues := loss.Check(good, rollout.Health{}); len(issues) > 0 {
		t.Fatalf("approved retirement: %v", issues)
	}
	for _, broken := range []rollout.Health{
		{},
		{VNIs: good.VNIs},
		{VNIs: good.VNIs[:1], BGPSessions: good.BGPSessions, InactiveVNIs: good.VNIs[1:]},
		{VNIs: []rollout.Service{{VNI: 10100, Layer: "L2", Domain: "200"}, good.VNIs[1]}, BGPSessions: good.BGPSessions},
		{VNIs: []rollout.Service{good.VNIs[0], {VNI: 50000, Layer: "L2", Domain: "PROD"}}, BGPSessions: good.BGPSessions},
	} {
		if issues := gain.Check(rollout.Health{}, broken); len(issues) == 0 {
			t.Fatalf("accepted incomplete activation: %+v", broken)
		}
	}
	for _, remaining := range []rollout.Health{
		good,
		{InactivePeers: good.BGPSessions},
		{InactiveVNIs: good.VNIs},
		{VNIs: []rollout.Service{{VNI: 10100, Layer: "L2", Domain: "101"}}},
	} {
		if issues := loss.Check(good, remaining); len(issues) == 0 {
			t.Fatalf("accepted incomplete retirement: %+v", remaining)
		}
	}
	prior := good
	prior.NVEPeers = []string{"192.0.2.1"}
	if issues := loss.Check(prior, rollout.Health{}); !slices.Equal(issues, []string{"nve peer 192.0.2.1 lost"}) {
		t.Fatalf("unrelated adjacency loss missed: %+v", issues)
	}
}

func TestActiveVLANLossStopsRollout(t *testing.T) {
	t.Parallel()
	health := func(active string) rollout.Health {
		return rollout.HealthOf(device.State{VPC: &device.VPCStatus{
			Members:   []device.VPCMember{{ID: 10, Port: "Po10", Up: true, VLANs: active}},
			PeerLinks: []device.VPCLink{{Port: "Po99", Up: true, VLANs: active}},
		}})
	}
	before := health("100-102,200")
	for _, tc := range []struct {
		name, vlans string
		losses      int
	}{
		{"added", "200,100-103", 0},
		{"removed", "100,102,200", 2},
		{"missing", "", 2},
		{"invalid", "100,7000", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := rollout.Gate(before, health(tc.vlans)); len(got) != tc.losses {
				t.Fatal(got)
			}
		})
	}
	d := rollout.Transition{Removed: rollout.Services{VNIs: []rollout.Service{{VNI: 10101, Layer: "L2", Domain: "101"}}}}
	if got := d.Check(before, health("100,102,200")); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestRestoreOnlyRetiresProvenNewAttachment(t *testing.T) {
	t.Parallel()
	health := func(ids ...int) rollout.Health {
		v := &device.VPCStatus{DomainID: 10, PeerOK: true, KeepaliveOK: true, ConsistencyOK: true, PerVLANConsistent: true, Type2Consistent: true}
		for _, id := range ids {
			v.Members = append(v.Members, device.VPCMember{ID: id, Port: fmt.Sprintf("port-channel%d", id), Up: true, Consistent: true, VLANs: "100"})
		}
		return rollout.HealthOf(device.State{VPC: v})
	}
	cfg := &device.Config{VPC: &device.VPCDomain{ID: 10}, Interfaces: map[string]device.Interface{"port-channel10": {VPC: 10}}}
	before, after, checkpoint := health(10, 20), health(10), health(10)
	d := rollout.Transition{}
	if lost := d.CheckRestore(before, after, checkpoint, cfg); len(lost) > 0 {
		t.Fatalf("legitimate retirement rejected: %v", lost)
	}
	if len(d.Check(before, after)) == 0 {
		t.Fatal("restore allowance escaped to ordinary deployment or mutated before")
	}
	for _, tc := range []struct {
		name              string
		after, checkpoint rollout.Health
		cfg               *device.Config
	}{
		{"no checkpoint proof", after, rollout.Health{}, cfg},
		{"missing original leg", after, health(), cfg},
		{"missing restored leg", health(), checkpoint, cfg},
		{"wrong restored leg", health(11), checkpoint, cfg},
		{"no configuration", after, checkpoint, nil},
		{"incomplete configuration", after, checkpoint, &device.Config{VPC: cfg.VPC}},
	} {
		if lost := d.CheckRestore(before, tc.after, tc.checkpoint, tc.cfg); len(lost) == 0 {
			t.Errorf("%s authorized the retirement", tc.name)
		}
	}
}
