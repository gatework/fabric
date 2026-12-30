package synth_test

import (
	"slices"
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/maintenance"
	"github.com/gatework/fabric/internal/topology"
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
