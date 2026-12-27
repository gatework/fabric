package cli

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"sync"
	"time"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/vendors/cisco"

	fd "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
)

// collectionReuse verifies the latest acquisition for the selected environment and identity.
func collectionReuse(ctx context.Context, e env, targets []device.Device, now time.Time, maxAge time.Duration) (map[netip.Addr]capture.Capture, error) {
	if maxAge <= 0 || len(targets) == 0 {
		return map[netip.Addr]capture.Capture{}, nil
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
	rows, err := environment.CurrentMembersFor(environment.WithPrivateEnvironment(ctx, name), path, "fabric", targets, nil)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	result := map[netip.Addr]capture.Capture{}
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
		if !m.Receipt.BatchStored || m.Receipt.Identity != cache.IdentityMatched || m.Receipt.Failure != "" || m.Receipt.StorageFailure != "" || m.Receipt.CloseFailure != "" || m.Capture.DeviceKey != m.Receipt.DeviceKey() {
			continue
		}
		if _, err := environment.MatchCommands(m.Receipt, m.Capture); err == nil && completeWithin(ctx, m.Capture, now, maxAge) {
			result[d.Mgmt] = m.Capture
		}
	}
	return result, ctx.Err()
}

var configPlan = sync.OnceValues(func() (driver.ConfigPlan, error) { return driver.ReadConfigPlan(cisco.NewNXOS()) })

func completeWithin(ctx context.Context, c capture.Capture, now time.Time, maxAge time.Duration) bool {
	if c.Empty() {
		return false
	}
	for _, o := range c.Outputs {
		if !nxos.UsableOutput(o) || o.RecordedAt.IsZero() || o.RecordedAt.After(now) || now.Sub(o.RecordedAt) > maxAge {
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
	for _, p := range nxos.Probes() {
		if !sw.Has(p.Dimension) {
			return false
		}
		if _, ok := c.Answer(p.Command); !ok && !(sw.Configured() && nxos.Absent(sw.Config, p.Dimension)) {
			return false
		}
	}
	return true
}
