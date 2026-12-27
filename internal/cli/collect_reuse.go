package cli

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/vendors/cisco"

	fd "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

// collectionReuse verifies the latest acquisition for the selected environment and identity.
func collectionReuse(ctx context.Context, e env, targets []device.Device, now time.Time, maxAge time.Duration) (map[netip.Addr]fleet.ReusableCapture, error) {
	if maxAge <= 0 || len(targets) == 0 {
		return map[netip.Addr]fleet.ReusableCapture{}, nil
	}
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	name := e.environmentName
	if name == "" {
		name = layout.EnvironmentName(nil)
	}
	path, err := environment.Path(layout.DatabaseTarget(name), name)
	if err != nil {
		return nil, err
	}
	boundaries, err := app.LoadBoundaries(ctx, layout, name)
	if err != nil {
		return nil, err
	}
	plan := e.collectionPlan
	var commands []string
	for _, p := range nxos.Probes() {
		if plan.Dimensions == nil || slices.Contains(plan.Dimensions, p.Dimension) {
			commands = append(commands, p.Command)
		}
	}
	commands = append(commands, plan.Optional...)
	rows, err := environment.CurrentMembersFor(environment.WithPrivateEnvironment(ctx, name), path, "fabric", targets, plan.Dimensions, commands...)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	result := map[netip.Addr]fleet.ReusableCapture{}
	wanted := map[string]device.Device{}
	for _, d := range targets {
		wanted[cache.DeviceKey(d, d.Labels["view"])] = d
	}
	for _, m := range rows {
		if m.Err != nil {
			continue
		}
		d, ok := wanted[m.Receipt.DeviceKey()]
		if !ok {
			continue
		}
		delete(wanted, m.Receipt.DeviceKey())
		if !m.Receipt.BatchStored || fleet.DegradedReceipt(&m.Receipt) || m.Capture.DeviceKey != m.Receipt.DeviceKey() {
			continue
		}
		// CurrentMembersFor checked the original receipt, all command metadata
		// and the selected bodies. Never republish unverified optional probes.
		c := m.Capture
		c.Outputs = slices.DeleteFunc(c.Outputs, func(o capture.Output) bool {
			return slices.Contains(plan.Optional, o.Command) && (!freshCommand(o, now, maxAge) || !nxos.UsableOutput(o))
		})
		if boundaries.Check(d, c) == nil && completeWithin(ctx, c, now, maxAge, plan.Dimensions...) {
			result[d.Mgmt] = fleet.ReusableCapture{Capture: c, LastAttempt: m.Receipt.LastAttempt}
		}
	}
	return result, ctx.Err()
}

var configPlan = sync.OnceValues(func() (driver.ConfigPlan, error) { return driver.ReadConfigPlan(cisco.NewNXOS()) })

func freshCommand(o capture.Output, now time.Time, maxAge time.Duration) bool {
	return o.Identity == cache.IdentityMatched && o.CollectionID != "" && !o.RecordedAt.IsZero() && !o.RecordedAt.After(now) && now.Sub(o.RecordedAt) <= maxAge
}

func completeWithin(ctx context.Context, c capture.Capture, now time.Time, maxAge time.Duration, dims ...evidence.Dimension) bool {
	if c.Empty() {
		return false
	}
	for _, o := range c.Outputs {
		if !nxos.UsableOutput(o) || !freshCommand(o, now, maxAge) {
			return false
		}
	}
	recorded, ok := c.Answer(nxos.RunningConfig)
	if !ok {
		return false
	}
	plan, err := configPlan()
	if err != nil {
		return false
	}
	text, err := plan.VerifyOutput(ctx, recorded)
	if err != nil || text == "" {
		return false
	}
	answers := nxos.Outputs(ctx, c)
	answers[nxos.RunningConfig] = text
	sw := nxos.Assemble(ctx, fd.Identity{Mgmt: c.Host}, answers)
	for _, p := range nxos.EffectiveProbes(sw.Config, dims) {
		if !sw.Has(p.Dimension) {
			return false
		}
		if _, ok := c.Answer(p.Command); !ok && !(sw.Configured() && nxos.Absent(sw.Config, p.Dimension)) {
			return false
		}
	}
	return true
}
