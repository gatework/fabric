package assure

import (
	"net/netip"
	"testing"

	"github.com/gatework/netops/v2/cache"
	nd "github.com/gatework/netops/v2/device"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
)

func TestComparisonsRequireSameDeviceViewAndEnvironment(t *testing.T) {
	t.Parallel()
	makeFleet := func(id, view, name, env string) *inventory.Fleet {
		addr := netip.MustParseAddr("192.0.2.55")
		d := nd.Device{ID: id, Name: name, Platform: nxos.Platform, Mgmt: addr, Labels: map[string]string{"view": view}}
		return &inventory.Fleet{SourceEnvironment: env, Freshness: []cache.Freshness{{Device: d}}, Switches: []*device.Switch{{Name: name, Mgmt: addr}}}
	}
	before := makeFleet("device-a", "view-a", "old-name", "lab")
	for _, tc := range []struct {
		name, id, view, env string
		comparable          bool
	}{
		{"rename", "device-a", "view-a", "lab", true},
		{"replacement", "device-b", "view-a", "lab", false},
		{"view", "device-a", "view-b", "lab", false},
		{"environment", "device-a", "view-a", "prod", false},
		{"missing identity", "", "view-a", "lab", false},
		{"mismatch", "device-a", "view-a", "lab", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			after := makeFleet(tc.id, tc.view, "new-name", tc.env)
			if tc.name == "mismatch" {
				after.Freshness[0].Receipt = &cache.Receipt{Identity: cache.IdentityMismatch}
			}
			pairs, order := pairSwitches(before, after)
			old := previousSwitches(before, after)
			if len(pairs) != len(order) || len(pairs)+len(old) != 2 || (len(old) == 1) != tc.comparable {
				t.Fatalf("diff reported %d pairs, regression compared %d members", len(pairs), len(old))
			}
		})
	}
}

func TestStatusDetectsWhollyUnobservedRegion(t *testing.T) {
	t.Parallel()
	r := &fabric.Region{Name: "isolated", Switches: []*fabric.Switch{{Name: "absent", Role: fabric.RoleLeaf}}}
	f := &inventory.Fleet{Intent: &fabric.Intent{Regions: []*fabric.Region{r}}}
	report, _, err := Status(t.Context(), CheckRequest{Fleet: f, Region: r.Name})
	if err != nil || !report.Incomplete() || len(report.Regions) != 1 || len(report.Regions[0].Switches) != 1 || report.Regions[0].LevelCode != "unknown" || report.Regions[0].Switches[0].LevelCode != "unknown" {
		t.Fatalf("missing region: %+v %v", report, err)
	}
}
