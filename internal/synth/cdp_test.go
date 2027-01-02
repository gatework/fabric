package synth_test

import (
	"slices"
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/maintenance"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/netops/v2/evidence"
)

func TestCDPConflictIsOrderIndependent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ local, port, neighbor, remote string }{
		{"R00-LEF001", "Eth1/49", "R00-SPN001", "Eth1/1"},
		{"R00-SPN001", "Eth1/1", "R00-LEF001", "Eth1/49"},
	} {
		f := small()
		sws := assemble(f)
		region := f.Intent.Regions[0]
		base := topology.Run(region, sws)
		i := slices.IndexFunc(sws, func(s *device.Switch) bool { return s.Name == tc.local })
		rows := &sws[i].State.Neighbors
		alias := device.CDPNeighbor{DeviceID: tc.neighbor + ".example.net", LocalPort: tc.port, RemotePort: tc.remote}
		*rows = append(*rows, alias)
		a := topology.Run(region, sws)
		if l, ok := linkOf(a, leafSpine1); !ok || !l.Healthy() || len(a.Neighbors) != len(base.Neighbors) {
			t.Errorf("equivalent rows on %s did not coalesce", tc.local)
		}
		other := alias
		other.RemotePort = "Eth1/12"
		*rows = append(*rows, other)
		a = topology.Run(region, sws)
		slices.Reverse(*rows)
		b := topology.Run(region, sws)
		if !slices.Equal(a.Neighbors, b.Neighbors) {
			t.Errorf("unstable adjacency order on %s", tc.local)
		}
		for _, audit := range []topology.Audit{a, b} {
			l, ok := linkOf(audit, leafSpine1)
			if !ok || l.Healthy() || l.State != topology.StateMiscabled || uplinksOf(audit, "R00-LEF001").Healthy != 1 {
				t.Errorf("conflicting %s reported as %v", tc.local, l.State)
			}
			rep, err := maintenance.Assess(region, audit, sws, "R00-SPN002")
			if err != nil || rep.Verdict != maintenance.VerdictBlocked || !slices.Contains(rep.Isolated, "R00-LEF001") {
				t.Errorf("maintenance despite conflicting %s alternate route, verdict %v, err %v", tc.local, rep.Verdict, err)
			}
		}
	}
}

func TestLLDPIdentityAndCoverage(t *testing.T) {
	t.Parallel()
	f := small()
	switches := assemble(f)
	i := slices.IndexFunc(switches, func(s *device.Switch) bool { return s.Name == "R00-LEF001" })
	leaf := switches[i]
	leaf.Coverage = leaf.Coverage.With(device.DimLLDP, evidence.StatusComplete)
	leaf.State.LLDP = []device.LLDPNeighbor{{LocalPort: "Eth1/49", RemotePort: "Eth1/1", Chassis: "0011.2233.4455"}}
	check := func(want topology.State) {
		t.Helper()
		a := topology.Run(f.Intent.Regions[0], switches)
		c, ok := linkOf(a, leafSpine1)
		if !ok || c.State != want || c.Healthy() != (want == topology.StateOK) {
			t.Fatalf("got %v healthy %t, want %v", c.State, c.Healthy(), want)
		}
	}
	check(topology.StateUnknown)
	restricted := topology.Observe("test", []*device.Switch{leaf}, true)
	if len(restricted.Neighbors) != 1 || !restricted.Neighbors[0].Redacted || restricted.Neighbors[0].Chassis != "" {
		t.Fatal("chassis identity exposed")
	}
	leaf.State.LLDP[0].SystemName = "R00-SPN001.example.net"
	check(topology.StateOK)
	leaf.State.LLDP = nil
	check(topology.StateMissing)
	leaf.Coverage = leaf.Coverage.With(device.DimLLDP, evidence.StatusPartial)
	check(topology.StateOK)
}
