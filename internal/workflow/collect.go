package workflow

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	ndevice "github.com/gatework/netops/device"

	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

// Collector reads the ordered NX-OS probes in a single session.
type Collector interface {
	Collect(ctx context.Context) (capture.Capture, error)
}

// CollectRequest collects into an immutable batch. Reused captures have been
// verified against every applicable dimension and the caller's age limit.
type CollectRequest struct {
	Targets  []ndevice.Device
	Dial     func(netip.Addr) Collector
	Root     string
	Reused   map[netip.Addr]capture.Capture
	Parallel int
	Started  func(netip.Addr)
	Finished func(netip.Addr, bool)
}

// CollectResult binds the device and per-command receipts to this batch.
type CollectResult = snapshot.DeviceReceipt

// Reusable reads the immutable former batch once. A failed, unknown,
// tampered, undated or stale response authorizes no reuse for its device.
func Reusable(ctx context.Context, root, environment string, targets []ndevice.Device, now time.Time, maxAge time.Duration) (map[netip.Addr]capture.Capture, error) {
	out := make(map[netip.Addr]capture.Capture)
	if maxAge <= 0 || root == "" {
		return out, nil
	}
	batchDir, err := filepath.EvalSymlinks(root)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	b, err := snapshot.ReadBatch(ctx, batchDir)
	if err != nil {
		return nil, err
	}
	if b.Environment != environment {
		return out, nil
	}
	recorded := make(map[string]ndevice.Device, len(b.Devices))
	for _, r := range b.Devices {
		if r.Stored && r.Error == "" && r.Failure == "" && r.Device.ID != "" {
			recorded[r.Mgmt] = r.Device
		}
	}
	for _, d := range targets {
		id, ok := recorded[d.Mgmt.String()]
		if !ok || id.ID != d.ID || id.Mgmt != d.Mgmt || id.Platform != d.Platform || id.Labels["view"] != d.Labels["view"] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c, err := snapshot.Raw(ctx, filepath.Join(batchDir, d.Mgmt.String()))
		if err != nil || len(c.Failures()) > 0 {
			continue
		}
		if reusableCapture(ctx, c, now, maxAge) {
			out[d.Mgmt] = c
		}
	}
	return out, ctx.Err()
}

func reusableCapture(ctx context.Context, c capture.Capture, now time.Time, maxAge time.Duration) bool {
	sw := nxos.Assemble(ctx, device.Identity{Mgmt: c.Host}, nxos.Outputs(ctx, c))

	for _, probe := range nxos.Probes() {
		if !sw.Has(probe.Dimension) {
			return false
		}
		o, ok := c.Answer(probe.Command)
		if !ok && sw.Configured() && nxos.Absent(sw.Config, probe.Dimension) {
			continue
		}
		if !ok || o.RecordedAt.IsZero() || o.RecordedAt.After(now) || now.Sub(o.RecordedAt) > maxAge {
			return false
		}
	}
	return true
}

// Collect executes a bounded batch, retaining successful commands on partial failure.
func Collect(ctx context.Context, req CollectRequest) ([]CollectResult, error) {
	run := func(ctx context.Context, d ndevice.Device) (CollectResult, error) {
		c, reused := req.Reused[d.Mgmt]
		source := cache.SourceReused
		var err error
		if !reused {
			source = cache.SourceCollected
			c, err = req.Dial(d.Mgmt).Collect(ctx)
		}
		return snapshot.StoreCapture(ctx, req.Root, d, c, source, err)
	}
	events := batch.Events[CollectResult]{
		Started: func(d ndevice.Device) {
			if req.Started != nil {
				req.Started(d.Mgmt)
			}
		},
		Finished: func(r batch.Result[CollectResult]) {
			if req.Finished != nil {
				req.Finished(r.Device.Mgmt, r.State == batch.StateSucceeded)
			}
		},
	}
	rep, err := batch.Run(ctx, req.Targets, batch.Options[CollectResult]{Workers: req.Parallel, Task: run, Events: events})
	out := make([]CollectResult, 0, len(rep.Results))
	for _, r := range rep.Results {
		out = append(out, r.Value)
	}
	return out, err
}
