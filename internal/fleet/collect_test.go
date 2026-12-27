package fleet_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/snapshot"

	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
)

func TestCollectKeepsRawVRFReceipts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.11"), Platform: nxos.Platform}
	commands := nxos.RawCaptures()
	at := time.Now().UTC()
	const text = "BGP summary information for VRF VXLAN, address family IPv4 Unicast"
	res, err := inventory.Collect(t.Context(), []device.Device{d}, dir, "lab", 1, batch.Events[inventory.CollectResult]{}, nil, func(context.Context, device.Device) (inventory.Observation, error) {
		return inventory.Observation{Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
			{Command: commands[0], Raw: text, RecordedAt: at},
			{Command: commands[1], Raw: "Invalid command", Failure: failure.CodeRejected, RecordedAt: at},
		}}}, nil
	})
	if err != nil || len(res) != 1 || res[0].Commands != 2 || res[0].Succeeded != 1 || res[0].Rejected != 1 || len(res[0].Failures) != 1 || res[0].Failures[0] != (inventory.CommandFailure{Command: commands[1], Code: failure.CodeRejected}) {
		t.Fatalf("collect: %v, %v", res, err)
	}
	c, err := snapshot.ReadDir(t.Context(), filepath.Join(dir, d.Mgmt.String()))
	if err != nil {
		t.Fatal(err)
	}
	ok, exists := c.Answer(commands[0])
	rejected, found := c.Output(commands[1])
	if !exists || ok.Raw != text || !found || rejected.Failure != failure.CodeRejected {
		t.Fatalf("unexpected VRF receipts: %+v", c.Outputs)
	}
}

func TestCollectRuntimeExport(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.13"), Platform: nxos.Platform}
	dir := t.TempDir()
	_, err := inventory.Collect(t.Context(), []device.Device{d}, dir, "lab", 1, batch.Events[inventory.CollectResult]{}, nil, func(context.Context, device.Device) (inventory.Observation, error) {
		return inventory.Observation{Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: "show version", Raw: "version", RecordedAt: time.Now()}}}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := device.New([]device.Device{d})
	if _, _, err := snapshot.ImportSet(t.Context(), t.TempDir(), "other", inv, dir, true); err == nil {
		t.Fatal("cross-environment import")
	}
	res, _, err := snapshot.ImportSet(t.Context(), t.TempDir(), "lab", inv, dir, true)
	if err != nil || res.Updated != 1 {
		t.Fatalf("export: %+v %v", res, err)
	}
}

func TestConflictingIdentityKeepsEvidenceOutOfPlanning(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := device.Device{ID: "leaf", Name: "leaf", Mgmt: netip.MustParseAddr("192.0.2.44"), Platform: nxos.Platform}
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: nxos.RunningConfig, Raw: "hostname leaf\n", RecordedAt: time.Now().UTC(), Identity: cache.IdentityMismatch}}}
	if err := snapshot.WriteExport(t.Context(), filepath.Join(root, d.Mgmt.String()), "lab", d, c); err != nil {
		t.Fatal(err)
	}
	f, err := inventory.LoadSnapshot(t.Context(), root, nil, inventory.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !f.ReadFailed || len(f.Switches) != 1 || f.Switches[0].Configured() || f.Freshness[0].Receipt.Identity != cache.IdentityMismatch || f.Freshness[0].Failure != failure.CodeDrifted {
		t.Fatal("conflicting identity became trusted configuration")
	}
}
