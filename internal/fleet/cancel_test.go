package fleet_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"

	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
)

func TestCancellationDiscardsIncompleteFleet(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.13"), Platform: nxos.Platform}
	rows := []batch.Result[inventory.Observation]{{Device: d, Value: inventory.Observation{Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: nxos.RunningConfig, Raw: "hostname leaf"}}}}}}
	got := inventory.LiveFleet(ctx, nil, 24, rows, true)
	if !got.ReadFailed || got.Selected(d.Mgmt) || len(got.Switches) != 0 || len(got.Freshness) != 0 {
		t.Fatal("canceled assembly returned a usable partial roster")
	}
	if _, err := inventory.ReadObservation(ctx, d, nil, nil, nil, cache.Policy{Mode: cache.ModeLive}); !errors.Is(err, context.Canceled) {
		t.Fatalf("want cancellation before driver initialization, got %v", err)
	}
}
