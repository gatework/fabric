package workflow

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"github.com/gatework/netops/batch"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	nd "github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/fabric/adopt"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/parallel"
	"github.com/gatework/fabric/vendors/nxos"
)

// Unassigned is the region of switches the intent does not declare.
const Unassigned = "unassigned"

// Fleet is every observed switch with the intent that names them.
type Fleet struct {
	Intent    *fabric.Intent
	Switches  []*device.Switch
	Freshness []cache.Freshness
}

// LoadOptions tune LoadSnapshot.
type LoadOptions struct {
	// Selector restricts fixed snapshots to matching switches.
	Selector *nd.Selector
	// SubnetBits groups switches into regions by management prefix when
	// there is no intent.
	SubnetBits int
	// Dimensions limits parsing; nil reads everything. Planning needs only
	// the configuration, which is several times faster to load.
	Dimensions []evidence.Dimension
	// Workers bounds concurrency; zero uses every CPU.
	Workers int
}

// ImpactDimensions loads configurations and the tables that locate
// endpoints, so plans can count the hosts they disturb.
func ImpactDimensions() []evidence.Dimension {
	return []evidence.Dimension{device.DimConfig, device.DimMACs, device.DimL2Routes, device.DimMACIPs}
}

// ConfigOnly loads only running configurations.
func ConfigOnly() []evidence.Dimension { return []evidence.Dimension{device.DimConfig} }

// LoadSnapshot reads a capture directory and assembles every switch, in
// parallel. With an intent, switches take their name, region, role and
// model from it; without one, roles are inferred from configuration and
// regions are the management subnets.
func LoadSnapshot(ctx context.Context, dir string, in *fabric.Intent, opt LoadOptions) (*Fleet, error) {
	dirs, err := snapshot.List(dir)
	if err != nil {
		return nil, err
	}
	if opt.Selector != nil {
		dirs = slices.DeleteFunc(dirs, func(dir string) bool {
			addr, err := netip.ParseAddr(filepath.Base(dir))
			return err == nil && !opt.Selector.MayMatchKnown(nd.Device{Mgmt: addr, Platform: nxos.Platform})
		})
	}
	keep := commandFilter(opt.Dimensions)
	type observation struct {
		sw     *device.Switch
		oldest time.Time
	}
	observations, errs := parallel.Map(ctx, opt.Workers, dirs, func(ctx context.Context, d string) (observation, error) {
		c, err := snapshot.ReadSome(d, keep)
		if err != nil {
			return observation{}, err
		}
		var oldest time.Time
		missingTime := false
		outs := make(map[string]string, len(c.Outputs))
		for cmd, o := range c.Outputs {
			outs[cmd] = o.Text
			if o.RecordedAt.IsZero() {
				missingTime = true
			} else if oldest.IsZero() || o.RecordedAt.Before(oldest) {
				oldest = o.RecordedAt
			}
		}
		if missingTime {
			oldest = time.Time{}
		}
		return observation{nxos.Assemble(ctx, device.Identity{Mgmt: c.Mgmt}, outs), oldest}, nil
	})
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	f := &Fleet{Intent: in, Switches: make([]*device.Switch, 0, len(observations))}
	stamps := make(map[netip.Addr]time.Time, len(observations))
	for _, o := range observations {
		f.Switches = append(f.Switches, o.sw)
		stamps[o.sw.Mgmt] = o.oldest
	}
	f.identify(opt.SubnetBits)
	if opt.Selector != nil {
		f.Switches = slices.DeleteFunc(f.Switches, func(sw *device.Switch) bool {
			id, hostname := snapshotIdentity(sw)
			return !opt.Selector.MatchNames(id, hostname)
		})
		if len(f.Switches) == 0 {
			return nil, fmt.Errorf("没有设备匹配选择器 %s", opt.Selector)
		}
	}
	for _, sw := range f.Switches {
		id, _ := snapshotIdentity(sw)
		f.Freshness = append(f.Freshness, cache.Freshness{Device: id, Oldest: stamps[sw.Mgmt]})
	}
	return f, nil
}

// Observation carries the capture chosen for a single device query.
type Observation struct {
	Capture   capture.Capture
	Refreshed bool
}

// LiveFleet assembles only successfully answered commands from this collection.
func LiveFleet(ctx context.Context, in *fabric.Intent, bits int, rows []batch.Result[Observation]) *Fleet {
	f := &Fleet{Intent: in}
	for _, row := range rows {
		c := row.Value.Capture
		meta := cache.Freshness{Device: row.Device, Refreshed: row.Value.Refreshed, Failure: failure.Primary(row.Err)}
		outs := make(map[string]string, len(c.Outputs))
		for _, o := range c.Outputs {
			if !o.OK() {
				continue
			}
			outs[o.Command] = snapshot.Clean(o.Raw, o.Command, o.Prompt)
			if meta.Oldest.IsZero() || o.RecordedAt.Before(meta.Oldest) {
				meta.Oldest = o.RecordedAt
			}
		}
		if len(outs) > 0 {
			f.Switches = append(f.Switches, nxos.Assemble(ctx, device.Identity{Mgmt: row.Device.Mgmt, Name: row.Device.Name}, outs))
		}
		f.Freshness = append(f.Freshness, meta)
	}
	f.identify(bits)
	return f
}

func snapshotIdentity(sw *device.Switch) (nd.Device, string) {
	id := nd.Device{ID: sw.Key(), Mgmt: sw.Mgmt, Name: sw.Name, Platform: nxos.Platform, Role: sw.Role.String(), Site: sw.Region, Model: sw.Model}
	var hostname string
	if sw.Config != nil {
		hostname = sw.Config.Hostname
		id.Version = sw.Config.Version
	}
	return id, hostname
}

// commandFilter accepts the commands of the requested dimensions.
func commandFilter(dims []evidence.Dimension) func(string) bool {
	if dims == nil {
		return nil
	}
	want := map[string]bool{}
	for _, p := range nxos.Probes() {
		if slices.Contains(dims, p.Dimension) {
			want[p.Command] = true
		}
	}
	return func(cmd string) bool { return want[cmd] }
}

// Regions returns the region names in order.
func (f *Fleet) Regions() []string {
	set := map[string]bool{}
	for _, sw := range f.Switches {
		set[sw.Region] = true
	}
	return slices.Sorted(maps.Keys(set))
}

// Members returns the switches of a region.
func (f *Fleet) Members(region string) []*device.Switch {
	var out []*device.Switch
	for _, sw := range f.Switches {
		if sw.Region == region {
			out = append(out, sw)
		}
	}
	return out
}

// ByKey indexes switches by management address.
func (f *Fleet) ByKey() map[string]*device.Switch {
	out := make(map[string]*device.Switch, len(f.Switches))
	for _, sw := range f.Switches {
		out[sw.Key()] = sw
	}
	return out
}

// Switch returns the switch with name.
func (f *Fleet) Switch(name string) (*device.Switch, error) {
	for _, sw := range f.Switches {
		if sw.Name == name {
			return sw, nil
		}
	}
	return nil, fmt.Errorf("workflow: switch %q not found", name)
}

// identify fills identities from the intent or from subnets.
func (f *Fleet) identify(bits int) {
	for _, sw := range f.Switches {
		if f.Intent != nil {
			if r, s, ok := f.locate(sw.Mgmt); ok {
				sw.Name, sw.Region, sw.Role, sw.Model = s.Name, r.Name, s.Role, s.Model
				continue
			}
			sw.Region = Unassigned
			continue
		}
		if sw.Configured() {
			sw.Role = adopt.InferRole(sw.Config)
		}
		if p, err := sw.Mgmt.Prefix(bits); err == nil && bits > 0 {
			sw.Region = p.String()
		} else {
			sw.Region = Unassigned
		}
	}
	slices.SortFunc(f.Switches, func(a, b *device.Switch) int {
		return cmp.Or(cmp.Compare(a.Region, b.Region), cmp.Compare(a.Name, b.Name), a.Mgmt.Compare(b.Mgmt))
	})
}

func (f *Fleet) locate(mgmt netip.Addr) (*fabric.Region, *fabric.Switch, bool) {
	for _, r := range f.Intent.Regions {
		for _, s := range r.Switches {
			if s.Mgmt.Addr == mgmt {
				return r, s, true
			}
		}
	}
	return nil, nil, false
}

// Reusable checks every applicable probe against the configuration and runtime TTLs.
func Reusable(ctx context.Context, c capture.Capture, p nboot.Environment) bool {
	config, ok := c.Answer("show running-config")
	if !ok {
		return false
	}
	cfg, err := nxos.ParseConfig(ctx, snapshot.Clean(config.Raw, config.Command, config.Prompt))
	if err != nil {
		return false
	}
	now := time.Now()
	for _, probe := range nxos.Probes() {
		if nxos.Absent(cfg, probe.Dimension) {
			continue
		}
		o, ok := c.Answer(probe.Command)
		ttl := p.RuntimeTTL
		if probe.Dimension == device.DimConfig {
			ttl = p.ConfigTTL
		}
		age := now.Sub(o.RecordedAt)
		if !ok || age < 0 || age > ttl {
			return false
		}
	}
	return true
}
