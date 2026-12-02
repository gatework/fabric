package workflow

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"github.com/gatework/netops/store/backup"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	nd "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"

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

// AssignmentDimensions includes endpoint impact and the evidence for preconditions
// persisted on server access ports, including an explicitly expected CDP peer.
func AssignmentDimensions() []evidence.Dimension {
	return append(ImpactDimensions(), device.DimInterfaces, device.DimCDP, device.DimPortChannels)
}

// ConfigOnly loads only running configurations.
func ConfigOnly() []evidence.Dimension { return []evidence.Dimension{device.DimConfig} }

// LoadSnapshot reads a capture directory and assembles every switch, in
// parallel. With an intent, switches take their name, region, role and
// model from it; without one, roles are inferred from configuration and
// regions are the management subnets.
func LoadSnapshot(ctx context.Context, dir string, in *fabric.Intent, opt LoadOptions) (*Fleet, error) {
	return loadSnapshot(ctx, dir, in, opt, nil)
}

// A diff also needs the original configuration text for ordered, masked line
// comparison. Return it from the same verified read as the parsed switch.
func loadSnapshot(ctx context.Context, dir string, in *fabric.Intent, opt LoadOptions, configs map[string]string) (*Fleet, error) {
	dirs, readCapture, err := captureSource(ctx, dir)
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
		sw        *device.Switch
		freshness cache.Freshness
		config    string
		hasConfig bool
	}
	observations, errs := parallel.Map(ctx, opt.Workers, dirs, func(ctx context.Context, d string) (observation, error) {
		c, err := readCapture(ctx, d, keep)
		if err != nil {
			return observation{}, err
		}
		outs := nxos.Outputs(ctx, c)
		o := observation{sw: nxos.Assemble(ctx, device.Identity{Mgmt: c.Host}, outs), freshness: storedFreshness(c)}
		if configs != nil {
			o.config, o.hasConfig = outs[nxos.RunningConfig]
		}
		return o, nil
	})
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	f := &Fleet{Intent: in, Switches: make([]*device.Switch, 0, len(observations))}
	receipts := make(map[netip.Addr]cache.Freshness, len(observations))
	for _, o := range observations {
		f.Switches = append(f.Switches, o.sw)
		receipts[o.sw.Mgmt] = o.freshness
		if o.hasConfig {
			configs[o.sw.Key()] = o.config
		}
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
		meta := receipts[sw.Mgmt]
		meta.Device, meta.Receipt.Device = id, id
		f.Freshness = append(f.Freshness, meta)
	}
	return f, nil
}

// captureSource adapts canonical backup receipts to the same NX-OS observations
// used by runtime snapshots. A missing configuration stays a missing dimension.
func captureSource(ctx context.Context, root string) ([]string, func(context.Context, string, func(string) bool) (capture.Capture, error), error) {
	if _, err := os.Stat(filepath.Join(root, "plan.json")); errors.Is(err, os.ErrNotExist) {
		dirs, err := snapshot.List(root)
		return dirs, snapshot.ReadCapture, err
	} else if err != nil {
		return nil, nil, err
	}
	dir, err := backup.Open(ctx, root)
	if err != nil {
		return nil, nil, err
	}
	var hosts []string
	for _, r := range dir.Records() {
		hosts = append(hosts, r.Host.String())
	}
	return hosts, func(ctx context.Context, name string, keep func(string) bool) (capture.Capture, error) {
		host, err := netip.ParseAddr(name)
		if err != nil {
			return capture.Capture{}, err
		}
		c := capture.Capture{Host: host}
		if keep != nil && !keep(nxos.RunningConfig) {
			return c, nil
		}
		raw, at, found, err := dir.Read(ctx, host, 64<<20)
		o := capture.Output{Command: nxos.RunningConfig, RecordedAt: at, Raw: raw}
		if err != nil || !found {
			if ctx.Err() != nil {
				return c, ctx.Err()
			}
			o.Failure = failure.CodeIncomplete
		}
		c.Outputs = []capture.Output{o}
		return c, nil
	}, nil
}

// A fixed export describes the commands actually recorded, including failures.
// Commands missing from a backup have no historical attempt or receipt.
func storedFreshness(c capture.Capture) cache.Freshness {
	probes := slices.DeleteFunc(nxos.Probes(), func(p nxos.Probe) bool {
		_, ok := c.Output(p.Command)
		return !ok
	})
	table, dims := probeTable(probes)
	r := ops.Receipt(nd.Device{Mgmt: c.Host}, table, dims, c, cache.SourceStored, nil)
	r.Stored = !c.Empty()
	return cache.Freshness{Receipt: &r, Oldest: oldestAnswer(c)}
}

// LiveFleet assembles the evidence selected by the environment query for each device.
func LiveFleet(ctx context.Context, in *fabric.Intent, bits int, rows []batch.Result[Observation]) *Fleet {
	f := &Fleet{Intent: in}
	for _, row := range rows {
		o := row.Value
		meta := o.Freshness
		meta.Device = row.Device
		if row.Err != nil {
			meta.Failure = failure.Primary(row.Err)
			meta.Refreshed = false
		}
		outs := nxos.Outputs(ctx, o.Capture)
		if len(outs) > 0 {
			sw := nxos.Assemble(ctx, device.Identity{Mgmt: row.Device.Mgmt, Name: row.Device.Name}, outs)
			if sw.Configured() {
				f.Switches = append(f.Switches, sw)
			}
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
	want := map[string]bool{}
	for _, p := range nxos.Probes() {
		if dims == nil || slices.Contains(dims, p.Dimension) {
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
	var addr netip.Addr
	if f.Intent != nil {
		if _, s, ok := f.Intent.Locate(name); ok {
			addr = s.Mgmt.Addr
		}
	}
	var found *device.Switch
	for _, sw := range f.Switches {
		if sw.Name != name || addr.IsValid() && sw.Mgmt != addr {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("workflow: switch %q is ambiguous", name)
		}
		found = sw
	}
	if found == nil {
		return nil, fmt.Errorf("workflow: switch %q not found", name)
	}
	return found, nil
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
