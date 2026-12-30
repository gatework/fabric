package provision_test

import (
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/provision"
)

func recommendPeers() (*device.Switch, *device.Switch) {
	a, b := cabledSwitch(leafA, 3, 10, 8), cabledSwitch(leafB, 20, 8, 9)
	a.Config.VPC = &device.VPCDomain{ID: 10, KeepaliveDest: "198.51.100.12", VirtualPeerLink: "10.0.0.12", VirtualPeerLinkSource: "10.0.0.11"}
	b.Config.VPC = &device.VPCDomain{ID: 10, KeepaliveDest: "198.51.100.11", VirtualPeerLink: "10.0.0.11", VirtualPeerLinkSource: "10.0.0.12"}
	return a, b
}

func TestRecommendAccess(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	a, b := recommendPeers()
	obs := provision.NewObservation([]*device.Switch{a, b})
	link := provision.AccessLink{ID: "link-1", Server: "APP01", Mode: "access"}
	q := provision.AccessScope{Network: "web", Dual: true}
	report, sheet := q.Recommend(in, obs, link)
	if report.State != "selected" || len(report.Candidates) != 1 || len(sheet.Links) != 1 || len(sheet.Links[0].Members) != 2 {
		t.Fatalf("invalid recommendation %+v %+v", report, sheet)
	}
	for _, target := range report.Candidates[0].Targets {
		if target.Port != "Ethernet1/8" || target.Idle != 2 || target.Excluded["intent_reserved"] != 1 {
			t.Fatalf("reserved ports or natural sorting ignored %+v", target)
		}
	}
	if got := len(in.Regions[0].Attachments); got != 3 {
		t.Fatal("recommendation modified intent")
	}
	q.Dual = false
	report, single := q.Recommend(in, obs, link)
	if report.State != "targets_ambiguous" || len(single.Links) != 0 {
		t.Fatalf("implicit single choice %+v", report)
	}
	q.Switch = leafA
	report, single = q.Recommend(in, obs, link)
	if report.State != "selected" || len(single.Links) != 1 || single.Links[0].Kind != "port" {
		t.Fatalf("explicit switch %+v", report)
	}
	result, err := sheet.Apply(in, obs)
	if err != nil || len(result.Wiring) != 1 || result.Wiring[0].PortChannel != 1 {
		t.Fatalf("invalid wiring %+v %v", result, err)
	}
}

func TestRecommendScopeAndEvidence(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	a, b := recommendPeers()
	obs := provision.NewObservation([]*device.Switch{a, b})
	q := provision.AccessScope{Network: "web", Dual: true}
	link := provision.AccessLink{ID: "link-1", Server: "APP01", Mode: "access"}
	assertState := func(state string) provision.Recommendation {
		t.Helper()
		rep, s := q.Recommend(in, obs, link)
		if rep.State != state || (len(s.Links) != 0) != (state == "selected") {
			t.Fatalf("want %s, got %+v", state, rep)
		}
		return rep
	}
	in.Regions = append(in.Regions, &fabric.Region{Name: "dc2", Networks: []*fabric.Network{{Name: "web", Tenant: "DEV", VLAN: 350}}})
	if len(assertState("network_ambiguous").Networks) != 2 {
		t.Fatal("missing network choices")
	}
	q.Tenant = "PROD"
	assertState("selected")
	q.VLAN = 350
	assertState("network_not_found")
	q.VLAN = 100
	q.VPCDomain = 20
	assertState("no_eligible_target")
	q.VPCDomain = 10
	link.Plane = "business"
	assertState("no_eligible_target")
	swA, _ := in.Regions[0].Switch(leafA)
	swB, _ := in.Regions[0].Switch(leafB)
	swA.Labels = map[string]string{"plane": "business"}
	swB.Labels = map[string]string{"plane": "storage"}
	link.Plane = ""
	if assertState("no_eligible_target").Candidates[0].Reason != "plane_mismatch" {
		t.Fatal("cross-plane pair accepted")
	}
	swB.Labels["plane"] = "business"
	link.Plane = "business"
	assertState("selected")
	b.State.VPC.PeerOK = false
	if assertState("no_eligible_target").Candidates[0].Reason != "vpc_unverified" {
		t.Fatal("unhealthy vPC accepted")
	}
	b.State.VPC.PeerOK = true
	b.Config.VLANs[100] = device.VLAN{VNI: 10300}
	if assertState("no_eligible_target").Candidates[0].Targets[1].Reason != "network_unverified" {
		t.Fatal("wrong VNI accepted")
	}
	b.Config.VLANs[100] = device.VLAN{VNI: 10100}
	b.Coverage = b.Coverage.With(device.DimMACs, evidence.StatusFailed)
	target := assertState("no_eligible_target").Candidates[0].Targets[1]
	if target.Excluded["incomplete_evidence"] != 2 || len(target.Missing) != 1 || target.Missing[0] != device.DimMACs || target.Switch != leafB {
		t.Fatalf("missing MAC evidence %+v", target)
	}
	b.Coverage = b.Coverage.With(device.DimMACs, evidence.StatusComplete)
	b.State.Interfaces[1].Up = true
	b.State.Interfaces[2].Up = true
	target = assertState("no_eligible_target").Candidates[0].Targets[1]
	if target.Excluded["not_idle"] != 2 {
		t.Fatalf("missing active port reasons %+v", target)
	}
}
