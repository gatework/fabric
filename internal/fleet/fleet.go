package fleet

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	shared "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/adopt"
	"github.com/gatework/fabric/internal/parallel"
	"github.com/gatework/fabric/vendors/nxos"
)

// Unassigned is the region of switches the intent does not declare.
const Unassigned = "unassigned"

// Publication identifies one immutable member and its selected observations.
type Publication struct {
	BatchID        string
	ObservationIDs map[string]string
}

// Fleet is every observed switch with the intent that names them.
type Fleet struct {
	Generation evidence.Digest
	// Owners is indexed by the management address of each bound inventory member.
	Owners            map[string]string
	SourceEnvironment string            // name of the inventory that supplied a current comparison
	runningConfigs    map[string]string // captured only for an explicit configuration comparison
	ReadFailed        bool              // a selected fixed-snapshot member could not be read
	Intent            *fabric.Intent
	Switches          []*device.Switch
	Freshness         []cache.Freshness
	Publications      map[netip.Addr]Publication
	// selected is the roster for this acquisition. A nil roster covers the full intent.
	selected map[netip.Addr]bool
	unseen   map[string][]fabric.Role // unobserved peers outside the intent roster
}

// LoadOptions tune LoadSnapshot.
type LoadOptions struct {
	Set          *shared.Set // resolved and identity-bound by the CLI, or nil for a directory
	AllowPartial bool        // read-only queries retain other devices after a member read failure
	// Selector restricts fixed snapshots to matching switches.
	Selector *nd.Selector
	Scope    map[netip.Addr]bool // nil includes the entire selected inventory
	// Without a declared topology, select the historical site and device
	// before opening member files. Legacy unnamed members need their config.
	ObservedRegion, ObservedSwitch string
	SecondRegion                   string // destination region when both ends of a path are constrained
	// SubnetBits groups switches into regions by management prefix when
	// there is no intent.
	SubnetBits int
	// Dimensions limits parsing; nil reads everything. Select the dimensions
	// required by the operation, including live evidence for write preconditions.
	Dimensions []evidence.Dimension
	// Workers bounds concurrency; zero uses every CPU.
	Workers int
}

// ImpactDimensions loads configurations and the local forwarding table used
// to count endpoints on affected ports and VLANs.
func ImpactDimensions() []evidence.Dimension {
	return []evidence.Dimension{device.DimConfig, device.DimMACs}
}

// AssignmentDimensions includes endpoint impact and the evidence for preconditions
// persisted on server access ports, including an explicitly expected CDP peer.
func AssignmentDimensions() []evidence.Dimension {
	return append(ImpactDimensions(), device.DimInterfaces, device.DimLLDP, device.DimCDP, device.DimPortChannels, device.DimVPC)
}

// ConfigOnly loads only running configurations.
func ConfigOnly() []evidence.Dimension { return []evidence.Dimension{device.DimConfig} }

// LoadSnapshot reads a capture directory and assembles every switch, in
// parallel. With an intent, switches take their name, region, role and
// model from it; without one, roles are inferred from configuration and
// regions are the management subnets.
func LoadSnapshot(ctx context.Context, dir string, in *fabric.Intent, opt LoadOptions) (*Fleet, error) {
	return LoadWithConfigs(ctx, dir, in, opt, nil)
}

// LoadWithConfigs also returns the original configuration for masked comparison.
// It uses the same verified read as the parsed switch.
func LoadWithConfigs(ctx context.Context, dir string, in *fabric.Intent, opt LoadOptions, configs map[string]string) (*Fleet, error) {
	var dirs []string
	var readCapture snapshot.CaptureReader
	ids := snapshotIdentities(in, opt.Set)
	if opt.Set != nil {
		dirs, readCapture = snapshot.SetSource(opt.Set, opt.AllowPartial)
	} else {
		var err error
		dirs, readCapture, err = snapshot.OpenSource(ctx, dir)
		if err != nil {
			return nil, err
		}
	}
	dirs = opt.selectDirectories(dirs, ids)
	keep := commandFilter(opt.Dimensions)
	observations, errs := parallel.Map(ctx, opt.Workers, dirs, func(ctx context.Context, d string) (fixedObservation, error) {
		return readFixedObservation(ctx, d, readCapture, keep, opt.AllowPartial, configs != nil)
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	f := &Fleet{Intent: in, Switches: make([]*device.Switch, 0, len(observations))}
	if opt.Set != nil {
		f.SourceEnvironment = opt.Set.Manifest.Environment
	}
	receipts := make(map[netip.Addr]cache.Freshness, len(observations))
	for _, o := range observations {
		if opt.ObservedSwitch != "" && ids[o.sw.Mgmt].observed(o.sw).device.Name != opt.ObservedSwitch {
			continue
		}
		f.Switches = append(f.Switches, o.sw)
		receipts[o.sw.Mgmt] = o.freshness
		if o.hasConfig {
			configs[o.sw.Key()] = o.config
		}
	}
	f.identify(opt.SubnetBits, ids)
	if opt.Selector != nil {
		f.selected = make(map[netip.Addr]bool)
		f.selectSnapshot(ids, opt.Selector)
		if len(f.Switches) == 0 && configs == nil {
			return nil, fmt.Errorf("没有设备匹配选择器 %s", opt.Selector)
		}
	}
	for _, sw := range f.Switches {
		id := ids[sw.Mgmt].observed(sw).device
		meta := receipts[sw.Mgmt]
		meta.Device = id
		if meta.Receipt != nil {
			meta.Receipt.Device = id
		}
		if meta.Failure != "" {
			f.ReadFailed = true
			if sw.Name == "" {
				sw.Name = id.Label()
			}
		}
		f.Freshness = append(f.Freshness, meta)
	}
	f.recordUnseen(ids, opt.SubnetBits)
	return f, nil
}

type fixedObservation struct {
	sw        *device.Switch
	freshness cache.Freshness
	config    string
	hasConfig bool
}

func readFixedObservation(ctx context.Context, d string, readCapture snapshot.CaptureReader, keep func(string) bool, partial, wantConfig bool) (fixedObservation, error) {
	c, err := readCapture(ctx, d, keep)
	if err != nil {
		if ctx.Err() != nil || !partial {
			return fixedObservation{}, err
		}
		addr, parseErr := netip.ParseAddr(filepath.Base(d))
		if parseErr != nil {
			return fixedObservation{}, err
		}
		code := failure.CodeStorage
		if errors.Is(err, fs.ErrNotExist) {
			code = failure.CodeIncomplete
		}
		o := fixedObservation{sw: &device.Switch{Mgmt: addr}, freshness: cache.Freshness{Failure: code}}
		return o, nil
	}
	sw, outs := assembleCapture(ctx, device.Identity{Mgmt: c.Host}, c)
	o := fixedObservation{sw: sw, freshness: storedFreshness(c)}
	if wantConfig && o.sw.Configured() {
		o.config, o.hasConfig = outs[nxos.RunningConfig]
	}
	return o, ctx.Err()
}

// An attempted, failed probe has different coverage from an unrequested one.
// A configuration-proven absence still needs no runtime command.
func assembleCapture(ctx context.Context, id device.Identity, c capture.Capture) (*device.Switch, map[string]string) {
	outs := nxos.Outputs(ctx, c)
	sw := nxos.Assemble(ctx, id, outs)
	for _, p := range nxos.Probes() {
		if o, ok := c.Output(p.Command); ok && !nxos.UsableOutput(o) && !nxos.Absent(sw.Config, p.Dimension) {
			sw.Coverage = sw.Coverage.With(p.Dimension, evidence.StatusFailed)
		}
	}
	return sw, outs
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
	// The fixed export says nothing about the current cache or the publication
	// of a batch. Preserve an identity conflict even when all reads succeeded.
	if r.IdentityConflict() {
		r.Failure = failure.CodeDrifted
	}
	return cache.Freshness{Receipt: &r, Failure: r.Failure, Oldest: oldestAnswer(c)}
}

// LiveFleet assembles the evidence selected by the environment query for each device.
func LiveFleet(ctx context.Context, in *fabric.Intent, bits int, rows []batch.Result[Observation], compare bool) *Fleet {
	f := &Fleet{
		Intent:    in,
		selected:  make(map[netip.Addr]bool, len(rows)),
		Switches:  make([]*device.Switch, 0, len(rows)),
		Freshness: make([]cache.Freshness, 0, len(rows)),
	}
	if compare {
		f.runningConfigs = map[string]string{}
	}
	ids := make(map[netip.Addr]snapshotIdentity, len(rows))
	for _, row := range rows {
		if ctx.Err() != nil {
			break
		}
		ids[row.Device.Mgmt] = snapshotIdentity{device: row.Device}
		f.selected[row.Device.Mgmt] = true
		o := row.Value
		if o.BatchID != "" {
			if f.Publications == nil {
				f.Publications = make(map[netip.Addr]Publication, len(rows))
			}
			f.Publications[row.Device.Mgmt] = Publication{BatchID: o.BatchID, ObservationIDs: maps.Clone(o.ObservationIDs)}
		}
		meta := o.Freshness
		meta.Device = row.Device
		if row.Err != nil {
			meta.Failure = failure.Primary(row.Err)
			meta.Refreshed = false
		}
		if !o.Capture.Empty() || compare {
			sw, outs := assembleCapture(ctx, device.Identity{Mgmt: row.Device.Mgmt, Name: row.Device.Name}, o.Capture)
			if sw.Configured() {
				if compare {
					f.runningConfigs[sw.Key()] = outs[nxos.RunningConfig]
				}
				f.Switches = append(f.Switches, sw)
			} else if compare {
				f.Switches = append(f.Switches, sw)
			}
		}
		f.Freshness = append(f.Freshness, meta)
	}
	// Never expose half of a topology as the selected fleet.
	if ctx.Err() != nil {
		return &Fleet{Intent: in, ReadFailed: true, selected: map[netip.Addr]bool{}}
	}
	f.identify(bits, ids)
	f.recordUnseen(ids, bits)
	return f
}

type snapshotIdentity struct {
	device  nd.Device
	aliases []string
}

func (opt LoadOptions) selectDirectories(dirs []string, ids map[netip.Addr]snapshotIdentity) []string {
	return slices.DeleteFunc(dirs, func(dir string) bool {
		addr, err := netip.ParseAddr(filepath.Base(dir))
		if err != nil {
			return false // Keep the read error for an invalid capture path.
		}
		id := ids[addr]
		id.device.Mgmt = addr
		ids[addr] = id
		id.device.Platform = cmp.Or(id.device.Platform, nxos.Platform)
		return !opt.includesMember(id)
	})
}

func (opt LoadOptions) includesMember(id snapshotIdentity) bool {
	d := id.device
	if opt.Scope != nil && !opt.Scope[d.Mgmt] || opt.Selector != nil && !opt.Selector.MayMatchKnown(d, id.aliases...) {
		return false
	}
	if region := unmanagedRegion(d, opt.SubnetBits); opt.ObservedRegion != "" && region != opt.ObservedRegion && (opt.SecondRegion == "" || region != opt.SecondRegion) {
		return false
	}
	return opt.ObservedSwitch == "" || d.Name == "" || d.Name == opt.ObservedSwitch
}

// Select using the historical inventory and the declared intent. Keep the
// recorded ID and view, and consider every known hostname for exclusions.
func snapshotIdentities(in *fabric.Intent, set *shared.Set) map[netip.Addr]snapshotIdentity {
	ids := map[netip.Addr]snapshotIdentity{}
	if set != nil {
		for _, m := range set.Manifest.Members {
			if m.Device.Platform == nxos.Platform {
				ids[m.Device.Mgmt] = snapshotIdentity{device: m.Device}
			}
		}
	}
	if in != nil {
		for _, r := range in.Regions {
			for _, sw := range r.Switches {
				d := ids[sw.Mgmt.Addr].device
				aliases := append(slices.Clone(sw.Aliases), d.Name)
				d.Mgmt, d.Name, d.Role, d.Site = sw.Mgmt.Addr, sw.Name, sw.Role.String(), r.Name
				d.ID, d.Platform = cmp.Or(d.ID, sw.Mgmt.String()), cmp.Or(d.Platform, nxos.Platform)
				d.Model, d.Vendor = cmp.Or(sw.Model, d.Model), cmp.Or(d.Vendor, "cisco")
				if len(sw.Labels) > 0 {
					labels := maps.Clone(sw.Labels)
					// Only the original inventory may supply a historical view.
					if set != nil {
						delete(labels, "view")
					}
					maps.Copy(labels, d.Labels)
					d.Labels = labels
				}
				ids[d.Mgmt] = snapshotIdentity{d, aliases}
			}
		}
	}
	return ids
}

func (id snapshotIdentity) observed(sw *device.Switch) snapshotIdentity {
	d := &id.device
	d.Mgmt, d.ID = sw.Mgmt, cmp.Or(d.ID, sw.Key())
	d.Name, d.Platform = cmp.Or(d.Name, sw.Name), cmp.Or(d.Platform, nxos.Platform)
	d.Role, d.Site, d.Model = cmp.Or(d.Role, sw.Role.String()), cmp.Or(d.Site, sw.Region), cmp.Or(d.Model, sw.Model)
	if sw.Config != nil {
		id.aliases = append(slices.Clone(id.aliases), sw.Config.Hostname)
		d.Version = sw.Config.Version
	}
	return id
}

// ExpectDeclared keeps inventory omissions distinct from explicit selector exclusions.
// No missing device is added to the list of actual collection targets.
func (f *Fleet) ExpectDeclared(available []nd.Device, sel nd.Selector, region, name string) {
	if f.Intent == nil || f.selected == nil {
		return
	}
	declared := snapshotIdentities(f.Intent, nil)
	for _, d := range available {
		delete(declared, d.Mgmt)
	}
	for addr, id := range declared {
		d := id.device
		if (region == "" || region == d.Site) && (name == "" || name == d.Name) && sel.MatchNames(d, id.aliases...) {
			f.selected[addr] = true
		}
	}
}

// ScopeInspection restricts a live regional inspection before opening device sessions.
// Returned targets retain their original inventory identity and logical view.
func ScopeInspection(targets []nd.Device, in *fabric.Intent, sel nd.Selector, region, name string, bits int) []nd.Device {
	declared := snapshotIdentities(in, nil)
	return slices.DeleteFunc(targets, func(d nd.Device) bool {
		if d.Platform != nxos.Platform || sel.Excludes(d) {
			return true
		}
		area := unmanagedRegion(d, bits)
		var aliases []string
		if in != nil {
			area = Unassigned
			if m, ok := declared[d.Mgmt]; ok {
				aliases = append(slices.Clone(m.aliases), d.Name)
				d.Name, d.Role, d.Site = m.device.Name, m.device.Role, m.device.Site
				area = d.Site
				labels := maps.Clone(m.device.Labels)
				if len(labels) > 0 {
					maps.Copy(labels, d.Labels)
					d.Labels = labels
				}
			}
		}
		return region != "" && region != area || name != "" && name != d.Name || !sel.MatchNames(d, aliases...)
	})
}

func unmanagedRegion(d nd.Device, bits int) string {
	if d.Site != "" {
		return d.Site
	}
	if p, err := d.Mgmt.Prefix(bits); err == nil && bits > 0 {
		return p.String()
	}
	return Unassigned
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

// Selected reports whether the inventory selection includes a device.
func (f *Fleet) Selected(addr netip.Addr) bool { return f.selected == nil || f.selected[addr] }

// UnseenRoles reports expected roles missing from the observations.
func (f *Fleet) UnseenRoles(region string) []fabric.Role { return slices.Clone(f.unseen[region]) }

// ObservedDevice projects the observed identity for authorizations and leases.
func ObservedDevice(sw *device.Switch) nd.Device { return (snapshotIdentity{}).observed(sw).device }

// OwnerFor returns a common execution owner. Unknown and mixed ownership
// both block execution, but only the latter calls for splitting the plan.
// The unchanged vPC peer is in scope too.
func (f *Fleet) OwnerFor(addresses []string) string {
	var owner string
	for _, addr := range addresses {
		next := f.Owners[addr]
		if next != "cli" && next != "motor" {
			return ""
		}
		if owner != "" && next != owner {
			owner = "mixed"
		} else {
			owner = next
		}
	}
	return owner
}

// WithIntent re-identifies a copy without mutating the original roster.
func (f *Fleet) WithIntent(in *fabric.Intent) *Fleet {
	out := &Fleet{Generation: f.Generation, Publications: maps.Clone(f.Publications), Owners: maps.Clone(f.Owners), SourceEnvironment: f.SourceEnvironment, Intent: in, Switches: make([]*device.Switch, 0, len(f.Switches))}
	for _, sw := range f.Switches {
		next := *sw
		out.Switches = append(out.Switches, &next)
	}
	out.identify(0, nil)
	return out
}

// RunningConfigs returns a copy of the running text retained for a comparison.
func (f *Fleet) RunningConfigs() map[string]string { return maps.Clone(f.runningConfigs) }

func (f *Fleet) selectSnapshot(ids map[netip.Addr]snapshotIdentity, sel *nd.Selector) {
	for addr, id := range ids {
		if sel.MatchNames(id.device, id.aliases...) {
			f.selected[addr] = true
		}
	}
	f.Switches = slices.DeleteFunc(f.Switches, func(sw *device.Switch) bool {
		id := ids[sw.Mgmt].observed(sw)
		matched := sel.MatchNames(id.device, id.aliases...)
		f.selected[sw.Mgmt] = matched
		return !matched
	})
}

// Declared switches already participate in the regional evidence rules. Keep
// the roles of other known peers whose configuration was omitted or unreadable.
func (f *Fleet) recordUnseen(ids map[netip.Addr]snapshotIdentity, bits int) {
	for _, sw := range f.Switches {
		if sw.Configured() {
			delete(ids, sw.Mgmt)
		}
	}
	if f.Intent != nil {
		for _, r := range f.Intent.Regions {
			for _, sw := range r.Switches {
				delete(ids, sw.Mgmt.Addr)
			}
		}
	}
	for _, id := range ids {
		region := Unassigned
		if f.Intent == nil {
			region = unmanagedRegion(id.device, bits)
		}
		role, _ := fabric.ParseRole(id.device.Role)
		if f.unseen == nil {
			f.unseen = map[string][]fabric.Role{}
		}
		if !slices.Contains(f.unseen[region], role) {
			f.unseen[region] = append(f.unseen[region], role)
		}
	}
}

// identify fills identities from the intent or from subnets.
func (f *Fleet) identify(bits int, ids map[netip.Addr]snapshotIdentity) {
	type member struct {
		region   *fabric.Region
		declared *fabric.Switch
	}
	inventory := make(map[netip.Addr]member)
	if f.Intent != nil {
		for _, r := range f.Intent.Regions {
			for _, sw := range r.Switches {
				inventory[sw.Mgmt.Addr] = member{r, sw}
			}
		}
	}
	for _, sw := range f.Switches {
		if f.Intent != nil {
			if m, ok := inventory[sw.Mgmt]; ok {
				r, s := m.region, m.declared
				sw.Name, sw.Region, sw.Role, sw.Model = s.Name, r.Name, s.Role, s.Model
				continue
			}
			sw.Region = Unassigned
			continue
		}
		if sw.Configured() {
			sw.Role = adopt.InferRole(sw.Config)
		}
		d := ids[sw.Mgmt].device
		d.Mgmt = sw.Mgmt
		sw.Region = unmanagedRegion(d, bits)
	}
	slices.SortFunc(f.Switches, func(a, b *device.Switch) int {
		return cmp.Or(cmp.Compare(a.Region, b.Region), cmp.Compare(a.Name, b.Name), a.Mgmt.Compare(b.Mgmt))
	})
}
