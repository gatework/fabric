package reach

import (
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/netops/v2/evidence"
)

func TestDuplicateNVERowsCannotProveOneWorkingPeer(t *testing.T) {
	t.Parallel()
	for _, ok := range []bool{true, false} {
		s := &device.Switch{Name: "leaf"}
		s.Coverage = s.Coverage.With(device.DimNVEPeers, evidence.StatusComplete).With(device.DimNVEVNIs, evidence.StatusComplete)
		s.State.NVEPeers = []device.NVEPeer{{Peer: "192.0.2.1", Up: ok}, {Peer: "192.0.2.1", Up: !ok}}
		s.State.NVEVNIs = []device.NVEVNI{{VNI: 10100, Layer: "L2", Domain: "100", Up: ok}, {VNI: 10100, Layer: "L2", Domain: "100", Up: !ok}}
		var h hops
		h.nvePeer("forward", s, "192.0.2.1")
		h.vni("forward", s, 10100, "L2", "100")
		if len(h.list) != 2 || h.list[0].Verdict != topology.VerdictUnknown || h.list[1].Verdict != topology.VerdictUnknown {
			t.Fatal(h.list)
		}
	}
}

func TestCommonUplinksDoNotProveInstalledRoutes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, spine string
		want        topology.Verdict
	}{
		{"shared", "spine1", topology.VerdictOK},
		{"unmodelled transit", "spine2", topology.VerdictUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			uplinks := []topology.Uplinks{
				{Switch: "a", Healthy: 1, Declared: 1, Redundancy: topology.RedundancyFull, Spines: []string{"spine1"}},
				{Switch: "b", Healthy: 1, Declared: 1, Redundancy: topology.RedundancyFull, Spines: []string{tc.spine}},
			}
			f := Fabric{Audits: []topology.Audit{{Region: "dc", Uplinks: uplinks}}}
			var h hops
			via := h.underlay(f, "dc", "a", "b")
			if len(h.list) != 1 || h.list[0].Verdict != tc.want || (len(via) > 0) != (tc.want == topology.VerdictOK) {
				t.Fatal(h.list, via)
			}
		})
	}
}
