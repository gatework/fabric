package assure

import (
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/evidence"
)

func TestDiscoveryIncompleteAndEmptyTables(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{Name: "leaf"}
	sw.State.Neighbors = []device.CDPNeighbor{{LocalPort: "Ethernet1/1", DeviceID: "old"}}
	sw.State.LLDP = []device.LLDPNeighbor{{LocalPort: "Ethernet1/2", SystemName: "unverified"}}
	sw.Coverage = sw.Coverage.With(device.DimCDP, evidence.StatusComplete).With(device.DimLLDP, evidence.StatusPartial).With(device.DimOSPF, evidence.StatusComplete)
	rows := observedLinks("lab", nil, sw, nil)
	if len(rows) != 1 || rows[0].Protocol != "cdp" || rows[0].Peer != "old" {
		t.Fatal(rows)
	}
	sw.State.LLDP = nil
	sw.Coverage = sw.Coverage.With(device.DimLLDP, evidence.StatusComplete)
	if rows := observedLinks("lab", nil, sw, nil); len(rows) != 0 {
		t.Fatalf("empty LLDP displaced by CDP: %v", rows)
	}
}
