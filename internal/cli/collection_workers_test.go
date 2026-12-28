package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
)

func TestCollectionWorkersThousandTargets(t *testing.T) {
	t.Parallel()
	targets := make([]device.Device, 1000)
	index := make(map[netip.Addr]int, len(targets))
	for i, addr := 0, netip.MustParseAddr("198.18.0.1"); i < len(targets); i, addr = i+1, addr.Next() {
		targets[i] = bootstrap.Switch(addr)
		index[addr] = i
	}
	for _, workers := range []int{4, 8, 16, 32, 50} {
		for _, interrupt := range []bool{false, true} {
			t.Run(fmt.Sprintf("parallel_%d/cancel_%t", workers, interrupt), func(t *testing.T) {
				t.Parallel()
				checkCollectionWorkers(t, targets, index, workers, interrupt)
			})
		}
	}
}

// Barrier the first wave before any worker returns. Simulate a fleet-wide
// interruption before any body is available so this checks scheduling and
// cancellation without timing sleeps or thousands of filesystem writes.
func checkCollectionWorkers(t *testing.T, targets []device.Device, index map[netip.Addr]int, workers int, interrupt bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var reads activeReads
	var total atomic.Int64
	seen := make([]atomic.Bool, len(targets))
	ready := make(chan struct{})
	fetch := reads.measure(func(ctx context.Context, d device.Device) (fleet.Observation, error) {
		if i, ok := index[d.Mgmt]; !ok || seen[i].Swap(true) {
			t.Errorf("unknown or duplicate target %v", d.Mgmt)
		}
		if int(total.Add(1)) == workers {
			if interrupt {
				cancel()
			}
			close(ready)
		}
		select {
		case <-ctx.Done():
			return fleet.Observation{}, ctx.Err()
		case <-ready:
			return fleet.Observation{}, failure.New(failure.CodeClosed, "before commands")
		}
	})
	rows, err := fleet.Collect(ctx, targets, t.TempDir(), "simulation", workers, batch.Events[fleet.CollectResult]{}, nil, fetch)
	want := len(targets)
	if interrupt {
		want = workers
	}
	if len(rows) != len(targets) || int(total.Load()) != want || reads.peak != workers || reads.active != 0 ||
		interrupt && !errors.Is(err, context.Canceled) || !interrupt && err != nil {
		t.Fatalf("rows=%d attempted=%d peak=%d active=%d err=%v", len(rows), total.Load(), reads.peak, reads.active, err)
	}
	for i, row := range rows {
		if row.Mgmt != targets[i].Mgmt.String() || row.FailureStage != "before_commands" || row.Retryable || row.Error == "" {
			t.Fatalf("unexpected result at %d: %+v", i, row)
		}
	}
	t.Logf("targets=%d runs=%d peak=%d remaining=%d", len(rows), total.Load(), reads.peak, reads.active)
}
