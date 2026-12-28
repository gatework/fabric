package status

import (
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/evidence"
)

func TestVNIStatusDistinguishesMembershipAndMissingEvidence(t *testing.T) {
	t.Parallel()
	const table = "Interface VNI State\n" +
		"nve1 10100 UnicastBGP Up CP L2 [100]\n" +
		"nve1 10101 UnicastBGP Down CP L2 [UC]\n" +
		"nve1 10102 UnicastBGP Down CP L2 [UC]\n" +
		"nve1 10103 UnicastBGP Up CP L2 [103]\n"
	for _, role := range []fabric.Role{fabric.RoleLeaf, fabric.RoleSpine, fabric.RoleUnset} {
		sw := &device.Switch{}
		sw.Name, sw.Role = "sw", role
		sw.Config = &device.Config{NVE: &device.NVE{Members: map[fabric.VNI]device.NVEMember{
			10100: {}, 10101: {}, 10104: {},
		}}}
		sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete)
		nxos.Observe(t.Context(), sw, device.DimNVEVNIs, table)
		get := func() Switch {
			return Build([]Input{{Name: "site", Switches: []*device.Switch{sw}}}).Regions[0].Switches[0]
		}
		want := Ratio{Known: true, Total: 3, Up: 1, Missing: 1, Down: 1, OutsideConfigDown: 1}
		if got := get(); got.VNIs != want || got.Level == LevelHealthy {
			t.Fatalf("role %v complete: %+v", role, got)
		}
		sw.Coverage = sw.Coverage.With(device.DimNVEVNIs, evidence.StatusPartial)
		want.Known, want.Missing = false, 0
		if got := get().VNIs; got != want {
			t.Fatalf("role %v partial table: %+v", role, got)
		}
		sw.Coverage = sw.Coverage.With(device.DimNVEVNIs, evidence.StatusComplete)
		sw.Config.NVE = nil
		if got := get().VNIs; got != (Ratio{Known: true, OutsideConfigDown: 2}) {
			t.Fatalf("role %v no configured members: %+v", role, got)
		}
		sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusPartial)
		if got := get().VNIs; got != (Ratio{UnclassifiedDown: 2}) {
			t.Fatalf("role %v incomplete configuration: %+v", role, got)
		}
	}
}
