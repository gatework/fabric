package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"path/filepath"
	"sync"
	"time"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/vendors/cisco"

	fd "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/disk"
	"github.com/gatework/netops/store/environment"
	"github.com/gatework/netops/store/snapshot"
)

// collectionReuse verifies the latest acquisition for the selected environment and identity.
func collectionReuse(ctx context.Context, e env, targets []device.Device, output string, now time.Time, maxAge time.Duration) (map[netip.Addr]capture.Capture, error) {
	if maxAge <= 0 || len(targets) == 0 {
		return map[netip.Addr]capture.Capture{}, nil
	}
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	name := e.environmentName
	if name == "" {
		name = layout.EnvironmentName(nil)
	}
	path, err := environment.Path(layout.DataRoot(), name)
	if err != nil {
		return nil, err
	}
	rows, err := environment.CurrentMembers(ctx, path, "fabric", targets)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	result := map[netip.Addr]capture.Capture{}
	wanted := map[string]device.Device{}
	for _, d := range targets {
		wanted[cache.DeviceKey(d, d.Labels["view"])] = d
	}
	for _, m := range rows {
		d, ok := wanted[m.Receipt.DeviceKey()]
		if !ok {
			continue
		}
		delete(wanted, m.Receipt.DeviceKey())
		if !m.Receipt.Stored || m.Receipt.Failure != "" || m.Receipt.StorageFailure != "" || m.Receipt.CloseFailure != "" || m.Capture.DeviceKey != m.Receipt.DeviceKey() {
			continue
		}
		if _, err := environment.MatchCommands(m.Receipt, m.Capture); err == nil && completeWithin(ctx, m.Capture, now, maxAge) {
			result[d.Mgmt] = m.Capture
		}
	}
	if len(wanted) == 0 {
		return result, ctx.Err()
	}
	return legacyCollectionReuse(ctx, output, name, wanted, result, now, maxAge)
}

func legacyCollectionReuse(ctx context.Context, output, name string, wanted map[string]device.Device, result map[netip.Addr]capture.Capture, now time.Time, maxAge time.Duration) (map[netip.Addr]capture.Capture, error) {
	root, err := filepath.EvalSymlinks(output)
	if errors.Is(err, fs.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	dir, err := filepath.EvalSymlinks(store.LatestDir(root))
	if errors.Is(err, fs.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, errors.New("采集目录的 latest 引用了其他目录")
	}
	raw, _, err := disk.ReadFile(ctx, filepath.Join(dir, "collection.json"), 64<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	var b struct {
		Environment string
		Devices     []struct {
			cache.Receipt
			Mgmt, Error string
		}
	}
	if err = json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	if b.Environment != name && !(b.Environment == "" && name == "default") {
		return result, nil
	}
	for _, row := range b.Devices {
		d, ok := wanted[row.DeviceKey()]
		if !ok || !row.Stored || row.Error != "" || row.Failure != "" || row.Device.ID == "" || row.Mgmt != d.Mgmt.String() {
			continue
		}
		c, err := snapshot.ReadLegacyDir(ctx, filepath.Join(dir, d.Mgmt.String()), nil)
		if err == nil && c.DeviceKey == row.DeviceKey() && completeWithin(ctx, c, now, maxAge) {
			result[d.Mgmt] = c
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
		if !o.OK() || o.RecordedAt.IsZero() || o.RecordedAt.After(now) || now.Sub(o.RecordedAt) > maxAge {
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
