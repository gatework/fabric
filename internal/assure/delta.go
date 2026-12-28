package assure

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/cache"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/delta"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
)

// DiffRequest compares two snapshot directories.
type DiffRequest struct {
	From, To       string
	FromSet, ToSet *snapshot.Set
	Selector       *nd.Selector
	Intent         *fabric.Intent
	SubnetBits     int
	Current        *inventory.Fleet // same-generation current environment, including the retained configuration text
	// Switch limits the comparison to one switch; empty compares all.
	Switch string
}

// Diff reports what changed between two collections: configuration
// block by block, masked, and the operational state both observed.
func Diff(ctx context.Context, req DiffRequest) (delta.Report, error) {
	opt := inventory.LoadOptions{SubnetBits: req.SubnetBits, Selector: req.Selector, Set: req.FromSet}
	textA, textB := map[string]string{}, map[string]string{}
	before, err := inventory.LoadWithConfigs(ctx, req.From, req.Intent, opt, textA)
	if err != nil {
		return delta.Report{}, fmt.Errorf("workflow: %s: %w", req.From, err)
	}
	after := req.Current
	if after == nil {
		opt.Set = req.ToSet
		after, err = inventory.LoadWithConfigs(ctx, req.To, req.Intent, opt, textB)
		if err != nil {
			return delta.Report{}, fmt.Errorf("workflow: %s: %w", req.To, err)
		}
	} else {
		textB = after.RunningConfigs()
	}
	if diffConflict(before, after, req.Switch) {
		return delta.Report{}, failure.New(failure.CodeDrifted, "fabric: snapshot comparison").Because("identity_mismatch")
	}
	byKey, order := pairSwitches(before, after)
	var pairs []delta.Pair
	for _, k := range order {
		p := byKey[k]
		if req.Switch != "" && p.Name != req.Switch {
			continue
		}
		if p.Before != nil && p.After != nil {
			a, okA := textA[p.Before.Key()]
			b, okB := textB[p.After.Key()]
			if okA && okB {
				changes, err := nxos.ConfigDiff(ctx, profiles.Cisco(), a, b)
				if err != nil {
					return delta.Report{}, fmt.Errorf("workflow: %s: %w", p.Name, err)
				}
				p.Config, p.ConfigKnown = changes, true
			}
		}
		pairs = append(pairs, *p)
	}
	if req.Switch != "" && len(pairs) == 0 {
		return delta.Report{}, fmt.Errorf("workflow: %w: %s", ErrUnknownSwitch, req.Switch)
	}
	if req.Selector != nil && len(pairs) == 0 {
		return delta.Report{}, fmt.Errorf("没有设备匹配选择器 %s", req.Selector)
	}
	from, to := filepath.Base(req.From), filepath.Base(req.To)
	if req.FromSet != nil {
		from = req.FromSet.ID
	}
	if req.ToSet != nil {
		to = req.ToSet.ID
	}
	if req.Current != nil {
		to = req.Current.SourceEnvironment
	}
	return delta.Compare(from, to, pairs), nil
}

func drifted(fr cache.Freshness) bool {
	return fr.Failure == failure.CodeDrifted || fr.Receipt != nil && fr.Receipt.IdentityConflict()
}

// A conflicted pair would otherwise look like a removal and an addition.
// Match both names of a renamed switch, leaving unrelated switches selectable.
func diffConflict(before, after *inventory.Fleet, name string) bool {
	fleets := []*inventory.Fleet{before, after}
	var selected map[netip.Addr]bool
	if name != "" {
		selected = make(map[netip.Addr]bool)
		for _, f := range fleets {
			for _, sw := range f.Switches {
				if sw.Name == name {
					selected[sw.Mgmt] = true
				}
			}
		}
	}
	for _, f := range fleets {
		for _, fr := range f.Freshness {
			if (name == "" || selected[fr.Device.Mgmt]) && drifted(fr) {
				return true
			}
		}
	}
	return false
}

// identityKeys excludes display names. Renames are comparable, while a
// replacement switch or a changed logical view starts a separate history.
func identityKeys(f *inventory.Fleet) map[string]string {
	keys := make(map[string]string, len(f.Freshness))
	for _, fr := range f.Freshness {
		d := fr.Device
		if d.ID == "" || !d.Mgmt.IsValid() || d.Platform == "" || drifted(fr) {
			continue
		}
		keys[d.Mgmt.String()] = f.SourceEnvironment + "\x00" + cache.DeviceKey(d, d.Labels["view"])
	}
	return keys
}

// A missing comparison must remain a coverage gap in the regression rules.
func previousSwitches(before, after *inventory.Fleet) map[string]*device.Switch {
	oldKeys, newKeys := identityKeys(before), identityKeys(after)
	previous := before.ByKey()
	for k := range previous {
		if oldKeys[k] == "" || oldKeys[k] != newKeys[k] {
			delete(previous, k)
		}
	}
	return previous
}

func pairSwitches(before, after *inventory.Fleet) (map[string]*delta.Pair, []string) {
	oldKeys, newKeys := identityKeys(before), identityKeys(after)
	byKey := map[string]*delta.Pair{}
	var order []string
	add := func(sw *device.Switch, later bool, ids map[string]string) {
		k := ids[sw.Key()]
		if k == "" {
			k = fmt.Sprintf("unbound:%t:%s", later, sw.Key())
		}
		p, ok := byKey[k]
		if !ok {
			p = &delta.Pair{}
			byKey[k] = p
			order = append(order, k)
		}
		p.Name, p.Region = sw.Name, sw.Region
		if later {
			p.After = sw
		} else {
			p.Before = sw
		}
	}
	for _, sw := range before.Switches {
		add(sw, false, oldKeys)
	}
	for _, sw := range after.Switches {
		add(sw, true, newKeys)
	}
	return byKey, order
}

// ErrUnknownSwitch reports a switch neither collection has.
var ErrUnknownSwitch = errors.New("unknown switch")
