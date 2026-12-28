package operator

import (
	"testing"

	"github.com/gatework/fabric/device"
)

func TestUnconfiguredVNIProjection(t *testing.T) {
	t.Parallel()
	v := device.NVEVNI{Interface: "nve1", VNI: 10100, Layer: "L2", Domain: "UC", Unconfigured: true, State: "Down"}
	row, ok := vniRow(v)
	if !ok || row.VLAN != 0 || row.VLANConfigured == nil || *row.VLANConfigured || row.Up == nil || *row.Up {
		t.Fatalf("missing down VNI: %+v", row)
	}
	v.Up = true
	if _, ok := vniRow(v); ok {
		t.Fatal("accepted contradictory up flag")
	}
}
