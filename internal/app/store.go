package app

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/fabric/device"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

// StoredFleetReader binds an offline reader to one consistent database generation.
func StoredFleetReader(ctx context.Context, layout nboot.Env, profile nboot.Environment, targets []nd.Device, dims []evidence.Dimension, legacy inventory.Collector) (inventory.Collector, error) {
	boundaries, err := LoadBoundaries(ctx, layout, profile.Name)
	if err != nil {
		return nil, err
	}
	readLegacy := func(ctx context.Context, d nd.Device) (inventory.Observation, error) {
		obs, err := legacy(ctx, d)
		if invalid := boundaries.Check(d, obs.Capture); invalid != nil {
			return inventory.Observation{}, invalid
		}
		return obs, err
	}
	path, err := environment.Path(layout.DatabaseTarget(profile.Name), layout.EnvironmentName(&profile))
	if err != nil {
		return nil, err
	}
	var commands []string
	if len(dims) > 0 {
		for _, probe := range nxos.Probes() {
			if probe.Dimension == device.DimConfig || slices.Contains(dims, probe.Dimension) {
				commands = append(commands, probe.Command)
			}
		}
	}
	members, err := environment.CurrentMembersFor(environment.WithPrivateEnvironment(ctx, layout.EnvironmentName(&profile)), path, "fabric", targets, dims, commands...)
	if errors.Is(err, fs.ErrNotExist) {
		return readLegacy, nil
	}
	if err != nil {
		return nil, err
	}
	byKey := make(map[string]environment.MemberRead, len(members))
	for _, m := range members {
		byKey[m.DeviceKey] = m
	}
	return func(ctx context.Context, d nd.Device) (inventory.Observation, error) {
		row, ok := byKey[cache.DeviceKey(d, d.Labels["view"])]
		if !ok {
			return readLegacy(ctx, d)
		}
		if row.Err != nil {
			return inventory.Observation{}, row.Err
		}
		if invalid := boundaries.Check(d, row.Capture); invalid != nil {
			return inventory.Observation{}, invalid
		}
		m := StoredMember{row.Member}
		ob, err := inventory.ReadObservation(ctx, d, dims, m, nil, cache.Policy{Mode: cache.ModeOffline, DefaultTTL: profile.RuntimeTTL, TTL: map[evidence.Dimension]time.Duration{device.DimConfig: profile.ConfigTTL}})
		ob.BatchID = row.CollectionID
		ob.ObservationIDs = make(map[string]string, len(row.ObservationIDs))
		for i, output := range row.Capture.Outputs {
			// Capture.Output uses the final response for a repeated command.
			ob.ObservationIDs[output.Command] = row.ObservationIDs[i]
		}
		restoreReceipt(&ob.Freshness, m.Receipt)
		return ob, err
	}, nil
}

// restoreReceipt keeps publication failures distinct from replay failures.
func restoreReceipt(f *cache.Freshness, published cache.Receipt) {
	// Refresh describes selected commands. Retain the original publication
	// and merge outcomes, which a successful read alone cannot establish.
	if r := f.Receipt; r != nil {
		r.BatchStored, r.Stored = published.BatchStored, published.Stored
		r.LastAttempt = published.LastAttempt
		r.Snapshot = slices.Clone(published.Snapshot)
		r.CloseFailure, r.StorageFailure = published.CloseFailure, published.StorageFailure
		if published.Source == cache.SourceFallback || published.Source == cache.SourceUnavailable {
			r.Source = published.Source
		}
		if published.Identity == cache.IdentityMismatch {
			r.Identity = cache.IdentityMismatch
		}
	}
	if published.Failure != "" {
		f.Failure = published.Failure
	}
}

// StoredMember adapts one committed collection member for read-only replay.
type StoredMember struct{ environment.Member }

// Load returns only the requested device capture.
func (m StoredMember) Load(ctx context.Context, host netip.Addr) (capture.Capture, bool, error) {
	return m.Capture, host == m.Device.Mgmt && !m.Capture.Empty(), ctx.Err()
}

// Status returns the persisted receipt, including its latest failure.
func (m StoredMember) Status(ctx context.Context, host netip.Addr) (cache.Status, bool, error) {
	return cache.Status{Receipt: &m.Receipt, Failure: m.Receipt.Failure, LastAttempt: m.Receipt.LastAttempt}, host == m.Device.Mgmt, ctx.Err()
}

// MergeReport rejects writes to a fixed observation.
func (StoredMember) MergeReport(context.Context, capture.Capture) (capture.Capture, cache.MergeReport, error) {
	return capture.Capture{}, nil, fs.ErrPermission
}

// SetStatus rejects modifications to the committed receipt.
func (StoredMember) SetStatus(context.Context, netip.Addr, cache.Status) error {
	return fs.ErrPermission
}
