package app

import (
	"fmt"
	"testing"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/netops/v2/evidence"
)

func TestLearningIncludesPortSourceClock(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 30, 0, 0, time.UTC)
	old := now.Add(-45 * time.Minute)
	binding := endpoint.Location{Source: device.DimMACIPs, PortSource: device.DimMACs, PeerLearned: true}
	proofs := []taskProof{{dim: device.DimConfig, proof: proof{at: now.Add(-24 * time.Hour)}}, {dim: device.DimMACIPs, proof: proof{at: now}}, {dim: device.DimMACs, proof: proof{at: old}}}
	var g LearningGroup
	g.record(binding, proofs, false)
	if g.Peer != 1 || g.Local != 0 || g.Remote != 0 || !g.First.Equal(old) || !g.Last.Equal(now) || g.Partial {
		t.Fatalf("deduplicated MAC-IP and peer FDB binding: %+v", g)
	}
	var missing LearningGroup
	missing.record(binding, proofs[:2], false)
	if !missing.Partial || missing.Peer != 0 || !missing.First.IsZero() {
		t.Fatalf("missing evidence: %+v", missing)
	}
	var overlay LearningGroup
	overlay.record(binding, proofs, true)
	if !overlay.Partial || overlay.Peer != 0 {
		t.Fatal("missing NVE ignored")
	}
	overlay = LearningGroup{}
	overlay.record(binding, append(proofs, taskProof{dim: device.DimNVEVNIs, proof: proof{at: old}}), true)
	if overlay.Partial || !overlay.NVEFirst.Equal(old) || !overlay.ConfigLast.Equal(now.Add(-24*time.Hour)) || !overlay.First.Equal(old) {
		t.Fatal("wrong scope clock")
	}
	var unresolved LearningGroup
	unresolved.record(endpoint.Location{Source: device.DimMACIPs, Conflict: true}, proofs, false)
	if !unresolved.Partial || unresolved.Remote != 0 || unresolved.Local != 0 || unresolved.Peer != 0 {
		t.Fatalf("unknown placement: %+v", unresolved)
	}
}

func TestLearningIncludesEntireRoutingDomainBeforeLimit(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 15, 12, 30, 0, 0, time.UTC)
	old := now.Add(-31 * time.Minute)
	g := &taskRegion{ids: map[string]string{}}
	proofs := map[string][]taskProof{}
	add := func(i int, vrf string, at time.Time) {
		name := fmt.Sprintf("leaf%d", i)
		vlan := fabric.VLAN(100 + i)
		sw := &device.Switch{Name: name, Region: "dc1", Config: device.NewConfig()}
		sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete).With(device.DimMACIPs, evidence.StatusComplete)
		sw.Config.VLANs[vlan] = device.VLAN{VNI: fabric.VNI(10100 + i)}
		sw.Config.Interfaces[vlan.SVI()] = device.Interface{VRF: vrf}
		sw.State.MACIPs = []device.MACIPRoute{{Topology: vlan.String(), MAC: fabric.MAC(fmt.Sprintf("0200.0000.%04x", i+1)), IP: "192.0.2.10", Producer: "HMM", NextHops: []string{"Ethernet1/1"}}}
		g.switches = append(g.switches, sw)
		g.ids[name] = name
		proofs[name] = []taskProof{{dim: device.DimConfig, proof: proof{at: at}}, {dim: device.DimMACIPs, proof: proof{at: at}}}
	}
	read := func() FirstHopReport {
		var r FirstHopReport
		r.learn(FirstHopRequest{Target: "192.0.2.10"}, "dc1", g, proofs)
		return r
	}
	add(0, "blue", now)
	add(1, "green", old)
	if r := read(); len(r.Learning) != 2 || r.Learning[0].Status != "local" || !r.Learning[0].First.Equal(now) {
		t.Fatalf("different VRFs combined: %+v", r)
	}
	for i := 2; i <= 8; i++ {
		add(i, "blue", now)
	}
	add(9, "blue", old)
	r := read()
	if !r.MoreLearning || len(r.Learning) != 8 {
		t.Fatalf("wrong limit: %+v", r)
	}
	for _, row := range r.Learning {
		if row.Status != "conflict" || row.Local != 1 || !row.First.Equal(old) || !row.Last.Equal(now) || !row.ConfigFirst.Equal(old) {
			t.Fatalf("truncated dependency or merged counts: %+v", row)
		}
	}
	delete(proofs, "leaf9")
	if r := read(); !r.Learning[0].Partial || r.Learning[0].Status != "incomplete" {
		t.Fatalf("claim without proof: %+v", r)
	}
}
