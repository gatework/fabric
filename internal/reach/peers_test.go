package reach

import (
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/netops/v2/evidence"
)

func TestIncompleteNVEPeerCoverageCannotEstablishFailure(t *testing.T) {
	t.Parallel()
	var h hops
	sw := &device.Switch{}
	sw.Coverage = sw.Coverage.With(device.DimNVEPeers, evidence.StatusPartial)
	h.nvePeer("forward", sw, "192.0.2.2")
	if len(h.list) != 1 || h.list[0].Verdict != topology.VerdictUnknown {
		t.Fatal(h.list)
	}
}
