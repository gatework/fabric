package device_test

import (
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/evidence"
)

func TestOperationalBindingsRequireUniqueOwnership(t *testing.T) {
	t.Parallel()
	primary := device.NVEVNI{VNI: 10100, Layer: "L2", Domain: "100", Up: true, State: "Up"}
	for _, tc := range []struct {
		name   string
		rows   []device.NVEVNI
		status evidence.Status
		want   device.Binding
	}{
		{"not observed", nil, evidence.StatusNotRequested, device.BindingUnknown},
		{"empty table", nil, evidence.StatusComplete, device.BindingAbsent},
		{"partial", []device.NVEVNI{primary}, evidence.StatusPartial, device.BindingUnknown},
		{"duplicate", []device.NVEVNI{primary, primary}, evidence.StatusComplete, device.BindingConflict},
		{"two VLANs", []device.NVEVNI{primary, {VNI: 10100, Layer: "L2", Domain: "200"}}, evidence.StatusComplete, device.BindingConflict},
		{"two VNIs", []device.NVEVNI{primary, {VNI: 10101, Layer: "L2", Domain: "100"}}, evidence.StatusComplete, device.BindingConflict},
		{"no domain", []device.NVEVNI{{VNI: 10100, Layer: "L2"}}, evidence.StatusComplete, device.BindingUnknown},
		{"cross layer", []device.NVEVNI{{VNI: 10100, Layer: "L3", Domain: "PROD"}}, evidence.StatusComplete, device.BindingConflict},
		{"match", []device.NVEVNI{primary}, evidence.StatusComplete, device.BindingMatched},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sw := &device.Switch{State: device.State{NVEVNIs: tc.rows}, Coverage: evidence.Coverage{}.With(device.DimNVEVNIs, tc.status)}
			if _, got := sw.Memberships().Lookup(10100, 100, ""); got != tc.want {
				t.Fatalf("lookup=%s want %s", got, tc.want)
			}
		})
	}
}
