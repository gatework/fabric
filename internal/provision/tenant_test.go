package provision_test

import (
	"errors"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/vendors/nxos"
)

func TestTenantReservesEveryObservedVNI(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	cfg := parseLeaf(t)
	cfg.VLANs[800] = device.VLAN{VNI: 50001}
	cfg.VRFs["existing"] = device.VRF{VNI: 50002}
	cfg.NVE.Members[50003] = device.NVEMember{}
	cfg.EVPN[50004] = device.EVPNVNI{}
	sw := nxos.Assemble(t.Context(), device.Identity{Name: "DC1-LEF01"}, map[string]string{nxos.RunningConfig: "hostname DC1-LEF01"})
	sw.Config = cfg
	obs := provision.NewObservation([]*device.Switch{sw})
	q := provision.AddTenant{Region: "dc1", Name: "DMZ"}
	_, res := apply(t, in, q, obs)
	if got := allocated(res, "l3vni"); got != "50005" {
		t.Fatalf("allocated %s, want 50005", got)
	}
	for _, vni := range []fabric.VNI{50001, 50002, 50003, 50004} {
		q.L3VNI = vni
		if _, _, err := provision.Apply(in, q, obs); !errors.Is(err, provision.ErrConflict) {
			t.Errorf("VNI %s collision: %v", vni, err)
		}
	}
	q.Name, q.L3VNI = "existing", 0
	if _, _, err := provision.Apply(in, q, obs); !errors.Is(err, provision.ErrConflict) {
		t.Errorf("existing VRF: %v", err)
	}
}
