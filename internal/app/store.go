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

type observeDevice = func(context.Context, nd.Device) (inventory.Observation, error)

// StoredFleetReader binds an offline reader to one consistent database generation.
func StoredFleetReader(ctx context.Context, layout nboot.Env, profile nboot.Environment, targets []nd.Device, dims []evidence.Dimension, legacy observeDevice) (observeDevice, error) {
	path, err := environment.Path(layout.DataRoot(), layout.EnvironmentName(&profile))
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
		return legacy, nil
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
			return legacy(ctx, d)
		}
		if row.Err != nil {
			return inventory.Observation{}, row.Err
		}
		m := StoredMember{row.Member}
		ob, err := inventory.ReadObservation(ctx, d, dims, m, nil, cache.Policy{Mode: cache.ModeOffline, DefaultTTL: profile.RuntimeTTL, TTL: map[evidence.Dimension]time.Duration{device.DimConfig: profile.ConfigTTL}})
		// Refresh describes selected commands. Retain the original publication
		// and merge outcomes, which a successful read alone cannot establish.
		if r := ob.Freshness.Receipt; r != nil {
			r.BatchStored, r.Stored = m.Receipt.BatchStored, m.Receipt.Stored
			r.Snapshot = slices.Clone(m.Receipt.Snapshot)
			r.CloseFailure, r.StorageFailure = m.Receipt.CloseFailure, m.Receipt.StorageFailure
		}
		if m.Receipt.Failure != "" {
			ob.Freshness.Failure = m.Receipt.Failure
		}
		return ob, err
	}, nil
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
