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

	"github.com/gatework/netops/cache"
	ndevice "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	shared "github.com/gatework/netops/store/snapshot"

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
	// runningConfigs holds the exact command bodies used for this comparison.
	runningConfigs map[string]string
	identity       map[netip.Addr]switchIdentity
	Batch          *snapshot.Batch
	Intent         *fabric.Intent
	Switches       []*device.Switch

	ReadErrors      map[netip.Addr]string    // stable, payload-free diagnostics for unreadable device receipts
	Observed        map[netip.Addr]time.Time // oldest known command time used per device
	incompletePeers map[string]bool          // online regions with an unobserved peer configuration
}

// LoadOptions tune LoadSnapshot.
type LoadOptions struct {
	// KeepRunningConfigs preserves command bodies for structural configuration diffs.
	KeepRunningConfigs bool
	Selector           ndevice.Selector
	// SubnetBits groups switches into regions by management prefix when
	// there is no intent.
	SubnetBits int
	// Dimensions limits parsing; nil reads everything. Planning needs only
	// the configuration, which is several times faster to load.
	Dimensions []evidence.Dimension
	// Workers bounds concurrency; zero uses every CPU.
	Workers int
	// AllowPartial lets read-only queries report other devices when one receipt is corrupt.
	AllowPartial bool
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
	b, err := snapshot.ReadBatch(ctx, dir)
	if err != nil {
		return nil, err
	}
	dirs, err := b.Directories()
	if err != nil {
		return nil, err
	}
	return loadFleet(ctx, in, opt, b, dirs, snapshot.ReadSome)
}

// LoadSavedFleet evaluates the named environment without acquiring or publishing observations.
func LoadSavedFleet(ctx context.Context, in *fabric.Intent, opt LoadOptions, path string, targets []ndevice.Device, raw *shared.Fleet) (*Fleet, error) {
	b := &snapshot.Batch{Path: path}
	dirs := make([]string, 0, len(targets))
	for _, d := range targets {
		dir := d.Mgmt.String()
		dirs = append(dirs, dir)
		b.Devices = append(b.Devices, snapshot.DeviceReceipt{Mgmt: dir, Receipt: cache.Receipt{Device: d}})
	}
	return loadFleet(ctx, in, opt, b, dirs, func(ctx context.Context, dir string, keep func(string) bool) (snapshot.Capture, error) {
		addr, err := netip.ParseAddr(dir)
		if err != nil {
			return snapshot.Capture{}, err
		}
		c, ok, err := raw.Load(ctx, addr)
		if err != nil {
			return snapshot.Capture{}, err
		}
		if !ok || c.Empty() {
			return snapshot.Capture{}, fmt.Errorf("missing saved evidence for %s", addr)
		}
		return snapshot.FromCapture(ctx, c, keep)
	})
}

func loadFleet(ctx context.Context, in *fabric.Intent, opt LoadOptions, b *snapshot.Batch, dirs []string, read func(context.Context, string, func(string) bool) (snapshot.Capture, error)) (*Fleet, error) {
	identities := switchIdentities(in, b)
	omitted := make(map[netip.Addr]bool)
	dirs = slices.DeleteFunc(dirs, func(dir string) bool {
		addr, err := netip.ParseAddr(filepath.Base(dir))
		if err != nil {
			return false
		}
		id := identities[addr]
		id.device.Mgmt = addr
		if opt.Selector.MayMatchKnown(id.device, id.receiptName) {
			return false
		}
		omitted[addr] = true
		return true
	})
	keep := commandFilter(opt.Dimensions)
	switches, errs := parallel.Map(ctx, opt.Workers, dirs, func(ctx context.Context, d string) (switchObservation, error) {
		c, err := read(ctx, d, keep)
		if err != nil {
			return switchObservation{}, err
		}
		return assembleObservedSwitch(ctx, c, opt.KeepRunningConfigs), nil
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !opt.AllowPartial {
		if err := errors.Join(errs...); err != nil {
			return nil, err
		}
	}
	f := &Fleet{identity: identities, Batch: b, Intent: in, Observed: make(map[netip.Addr]time.Time, len(switches)), ReadErrors: make(map[netip.Addr]string)}
	if opt.KeepRunningConfigs {
		f.runningConfigs = make(map[string]string, len(switches))
	}
	for i, o := range switches {
		if readErr := errs[i]; readErr != nil {
			addr, err := netip.ParseAddr(filepath.Base(dirs[i]))
			if err != nil {
				return nil, err
			}
			o.sw = &device.Switch{Identity: device.Identity{Mgmt: addr, Name: addr.String()}}
			for _, dim := range device.Dimensions() {
				o.sw.Coverage = o.sw.Coverage.With(dim, evidence.StatusFailed)
			}
			f.ReadErrors[addr] = "read_failed"
			if errors.Is(readErr, snapshot.ErrCorrupt) {
				f.ReadErrors[addr] = "integrity_mismatch"
			}
		}
		id := identities[o.sw.Mgmt]
		id.observedName = o.sw.Name
		identities[o.sw.Mgmt] = id
		f.Switches = append(f.Switches, o.sw)
		f.Observed[o.sw.Mgmt] = o.at
		if o.config != nil {
			f.runningConfigs[o.sw.Key()] = *o.config
		}
	}
	attempts := b.Devices
	if len(omitted) > 0 {
		attempts = slices.DeleteFunc(slices.Clone(attempts), func(r snapshot.DeviceReceipt) bool {
			addr, _ := netip.ParseAddr(r.Mgmt)
			return omitted[addr]
		})
	}
	if err := f.RecordCollectionFailures(attempts, opt.SubnetBits); err != nil {
		return nil, err
	}
	f.Select(opt.Selector)
	for addr := range omitted {
		f.incompletePeers[f.regionFor(addr, opt.SubnetBits)] = true
	}
	return f, nil
}

type switchIdentity struct {
	device       ndevice.Device
	receiptName  string
	observedName string
}

// IntentDevice maps an intent switch to its management inventory attributes.
func IntentDevice(r *fabric.Region, s *fabric.Switch) ndevice.Device {
	return ndevice.Device{ID: s.Mgmt.String(), Mgmt: s.Mgmt.Addr, Name: s.Name, Model: s.Model, Role: s.Role.String(), Site: r.Name, Platform: nxos.Platform, Vendor: "cisco", Labels: s.Labels}
}

func switchIdentities(in *fabric.Intent, b *snapshot.Batch) map[netip.Addr]switchIdentity {
	out := make(map[netip.Addr]switchIdentity)
	for _, r := range b.Devices {
		addr, _ := netip.ParseAddr(r.Mgmt)
		d := r.Device
		d.Mgmt = addr
		out[addr] = switchIdentity{device: d, receiptName: d.Name}
	}
	applyIntentIdentities(in, out)
	return out
}

func applyIntentIdentities(in *fabric.Intent, out map[netip.Addr]switchIdentity) {
	if in != nil {
		for _, region := range in.Regions {
			for _, s := range region.Switches {
				id := out[s.Mgmt.Addr]
				d := IntentDevice(region, s)
				d.ID = cmp.Or(id.device.ID, d.ID)
				d.Model = cmp.Or(d.Model, id.device.Model)
				if id.device.Labels != nil {
					labels := maps.Clone(id.device.Labels)
					maps.Copy(labels, d.Labels)
					d.Labels = labels
				}
				id.device = d
				out[d.Mgmt] = id
			}
		}
	}
}

// CollectionTargets resolves names, regions and selectors against the same identities used by the report.
// The returned devices retain their inventory identity for connecting and recording receipts.
func CollectionTargets(in *fabric.Intent, candidates []ndevice.Device, sel ndevice.Selector, region, name string, bits int) []ndevice.Device {
	f := Fleet{Intent: in, identity: make(map[netip.Addr]switchIdentity, len(candidates))}
	for _, d := range candidates {
		f.identity[d.Mgmt] = switchIdentity{device: d, receiptName: d.Name}
	}
	applyIntentIdentities(in, f.identity)
	var selected []ndevice.Device
	for _, target := range candidates {
		d := f.identity[target.Mgmt].device
		if name != "" && d.Name != name || region != "" && f.regionFor(target.Mgmt, bits) != region {
			continue
		}
		if sel.MatchNames(d, target.Name) {
			selected = append(selected, target)
		}
	}
	return selected
}

type switchObservation struct {
	config *string
	sw     *device.Switch
	at     time.Time
}

func assembleObservedSwitch(ctx context.Context, c snapshot.Capture, keepRunningConfig bool) switchObservation {
	var oldest time.Time
	unknownTime := false
	outs := make(map[string]string, len(c.Outputs))
	for cmd, o := range c.Outputs {
		outs[cmd] = o.Text
		if o.RecordedAt.IsZero() {
			unknownTime = true
		} else if oldest.IsZero() || o.RecordedAt.Before(oldest) {
			oldest = o.RecordedAt
		}
	}
	sw := nxos.Assemble(ctx, device.Identity{Mgmt: c.Mgmt}, outs)
	for _, p := range nxos.Probes() {
		if _, failed := c.Failures[p.Command]; failed {
			sw.Coverage = sw.Coverage.With(p.Dimension, evidence.StatusFailed)
		}
	}
	if unknownTime {
		oldest = time.Time{}
	}
	observed := switchObservation{sw: sw, at: oldest}
	if body, ok := outs["show running-config"]; keepRunningConfig && ok {
		observed.config = &body
	}
	return observed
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

// RecordCollectionFailures restores failed targets that had no output files
// and marks missing probes on failed sessions. Dimensions proved absent by
// a configuration remain complete.
func (f *Fleet) RecordCollectionFailures(results []CollectResult, bits int) error {
	byKey := f.ByKey()
	for _, r := range results {
		sw := byKey[r.Mgmt]
		if r.Error == "" && sw != nil {
			continue
		}
		if sw == nil {
			addr, err := netip.ParseAddr(r.Mgmt)
			if err != nil {
				return fmt.Errorf("workflow: invalid collection address %q: %w", r.Mgmt, err)
			}
			sw = &device.Switch{Identity: device.Identity{Mgmt: addr, Name: cmp.Or(r.Device.Name, r.Mgmt)}}
			if r.Error == "" {
				if f.ReadErrors == nil {
					f.ReadErrors = make(map[netip.Addr]string)
				}
				f.ReadErrors[addr] = "file_missing"
			}
			f.Switches = append(f.Switches, sw)
			byKey[r.Mgmt] = sw
		}
		for _, dim := range device.Dimensions() {
			if sw.Coverage.Status(dim) == evidence.StatusNotRequested {
				sw.Coverage = sw.Coverage.With(dim, evidence.StatusFailed)
			}
		}
	}
	f.identify(bits)
	f.incompletePeers = make(map[string]bool)
	for _, sw := range f.Switches {
		if !sw.Configured() {
			f.incompletePeers[sw.Region] = true
		}
	}
	return nil
}

// Select limits the observed fleet while preserving intent peers as unknown.
func (f *Fleet) Select(sel ndevice.Selector) {
	if f.incompletePeers == nil {
		f.incompletePeers = make(map[string]bool)
	}
	for _, sw := range f.Switches {
		if !sw.Configured() {
			f.incompletePeers[sw.Region] = true
		}
	}
	f.Switches = slices.DeleteFunc(f.Switches, func(sw *device.Switch) bool {
		id := f.identity[sw.Mgmt]
		d := id.device
		d.ID, d.Mgmt, d.Name = cmp.Or(d.ID, sw.Key()), sw.Mgmt, cmp.Or(d.Name, sw.Name)
		d.Model, d.Role, d.Site = cmp.Or(d.Model, sw.Model), cmp.Or(d.Role, sw.Role.String()), cmp.Or(d.Site, sw.Region)
		d.Vendor, d.Platform = cmp.Or(d.Vendor, "cisco"), cmp.Or(d.Platform, nxos.Platform)
		if sel.MatchNames(d, sw.Name, id.receiptName, id.observedName) {
			return false
		}
		f.incompletePeers[sw.Region] = true
		return true
	})
	if f.Intent != nil {
		seen := f.ByKey()
		for _, r := range f.Intent.Regions {
			if slices.ContainsFunc(r.Switches, func(sw *fabric.Switch) bool { return seen[sw.Mgmt.String()] == nil }) {
				f.incompletePeers[r.Name] = true
			}
		}
	}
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
		d := f.identity[sw.Mgmt].device
		sw.Name = cmp.Or(d.Name, sw.Name)
		sw.Model = cmp.Or(d.Model, sw.Model)
		if role, err := fabric.ParseRole(d.Role); err == nil {
			sw.Role = role
		} else if sw.Configured() {
			sw.Role = adopt.InferRole(sw.Config)
		}
		sw.Region = f.regionFor(sw.Mgmt, bits)
	}
	slices.SortFunc(f.Switches, func(a, b *device.Switch) int {
		return cmp.Or(cmp.Compare(a.Region, b.Region), cmp.Compare(a.Name, b.Name), a.Mgmt.Compare(b.Mgmt))
	})
}

// regionFor also locates an excluded peer from inventory or its management subnet.
func (f *Fleet) regionFor(addr netip.Addr, bits int) string {
	if f.Intent != nil {
		if r, _, ok := f.locate(addr); ok {
			return r.Name
		}
		return Unassigned
	}
	if site := f.identity[addr].device.Site; site != "" {
		return site
	}
	if p, err := addr.Prefix(bits); err == nil && bits > 0 {
		return p.String()
	}
	return Unassigned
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
