package assure

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/snapshot"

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
		{"command drift", "device-a", "view-a", "lab", false},
		{"member drift", "device-a", "view-a", "lab", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			after := makeFleet(tc.id, tc.view, "new-name", tc.env)
			switch tc.name {
			case "member drift":
				after.Freshness[0].Failure = failure.CodeDrifted
			case "command drift":
				after.Freshness[0].Receipt = &cache.Receipt{Dimensions: []cache.DimensionReceipt{{Commands: []cache.CommandReceipt{{Failure: failure.CodeDrifted}}}}}
			case "mismatch":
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

func TestDiffRejectsSnapshotIdentityDrift(t *testing.T) {
	t.Parallel()
	d := nd.Device{ID: "leaf", Name: "leaf", Mgmt: netip.MustParseAddr("192.0.2.44"), Platform: nxos.Platform}
	write := func(code failure.Code) string {
		root := t.TempDir()
		at := time.Now().UTC()
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: nxos.RunningConfig, Raw: "hostname leaf\n", RecordedAt: at}}}
		if code != "" {
			c.Outputs = append(c.Outputs, capture.Output{Command: "show cdp neighbors detail", Failure: code, RecordedAt: at})
		}
		if err := snapshot.WriteExport(t.Context(), filepath.Join(root, d.Mgmt.String()), "lab", d, c); err != nil {
			t.Fatal(err)
		}
		return root
	}
	good, drift, timeout := write(""), write(failure.CodeDrifted), write(failure.CodeTimeout)
	for _, req := range []DiffRequest{{From: good, To: drift}, {From: drift, To: good}, {From: good, To: drift, Switch: "leaf"}} {
		r, err := Diff(t.Context(), req)
		if failure.Primary(err) != failure.CodeDrifted || len(r.Switches) != 0 {
			t.Errorf("drift compared as %+v, err=%v", r.Switches, err)
		}
	}
	peer := nd.Device{ID: "peer", Name: "peer", Mgmt: netip.MustParseAddr("192.0.2.45"), Platform: nxos.Platform}
	for _, root := range []string{good, drift} {
		c := capture.Capture{Host: peer.Mgmt, Outputs: []capture.Output{{Command: nxos.RunningConfig, Raw: "hostname peer\n", RecordedAt: time.Now().UTC()}}}
		if err := snapshot.WriteExport(t.Context(), filepath.Join(root, peer.Mgmt.String()), "lab", peer, c); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Diff(t.Context(), DiffRequest{From: good, To: drift, Switch: "peer"})
	if err != nil || len(r.Switches) != 1 || !r.Switches[0].ConfigKnown {
		t.Errorf("independent peer: %+v, err=%v", r.Switches, err)
	}
	r, err = Diff(t.Context(), DiffRequest{From: good, To: timeout, Switch: "leaf"})
	if err != nil || len(r.Switches) != 1 || !r.Switches[0].ConfigKnown {
		t.Errorf("unrelated timeout: %+v, err=%v", r.Switches, err)
	}
}
