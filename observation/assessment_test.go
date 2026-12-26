package observation_test

import (
	"os"
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
)

func TestRecordReplacesForwardingEvidence(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../vendors/nxos/testdata/macs.txt")
	if err != nil {
		t.Fatal(err)
	}
	sw := &device.Switch{}
	if _, err := observation.Probe(nil, device.DimMACs); err == nil {
		t.Fatal("accepted missing observation")
	}
	for range 2 {
		if err := observation.Record(t.Context(), sw, device.DimMACs, string(data)); err != nil || !sw.Has(device.DimMACs) || len(sw.State.MACs) != 4 {
			t.Fatalf("refresh=%v entries=%d", err, len(sw.State.MACs))
		}
	}
	if err := observation.Record(t.Context(), sw, device.DimMACs, ""); err != nil || sw.Has(device.DimMACs) || len(sw.State.MACs) != 0 {
		t.Fatalf("empty refresh kept stale evidence: %v", err)
	}
}
