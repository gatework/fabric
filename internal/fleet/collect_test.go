package fleet_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store/snapshot"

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
	res, err := inventory.Collect(t.Context(), []device.Device{d}, dir, 1, batch.Events[inventory.CollectResult]{}, nil, func(context.Context, device.Device) (capture.Capture, error) {
		return capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
			{Command: commands[0], Raw: text, RecordedAt: at},
			{Command: commands[1], Raw: "Invalid command", Failure: failure.CodeRejected, RecordedAt: at},
		}}, nil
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
