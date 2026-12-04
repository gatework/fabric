package workflow

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/config"
	nd "github.com/gatework/netops/device"
	"github.com/gatework/netops/diff"
	"github.com/gatework/netops/parse"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/delta"
	"github.com/gatework/fabric/device"
)

// DiffRequest compares two snapshot directories.
type DiffRequest struct {
	From, To       string
	FromSet, ToSet *snapshot.Set
	Selector       *nd.Selector
	Intent         *fabric.Intent
	SubnetBits     int
	Current        *Fleet // same-generation current environment, including the retained configuration text
	// Switch limits the comparison to one switch; empty compares all.
	Switch string
}

// Diff reports what changed between two collections: configuration
// block by block, masked, and the operational state both observed.
func Diff(ctx context.Context, req DiffRequest) (delta.Report, error) {
	opt := LoadOptions{SubnetBits: req.SubnetBits, Selector: req.Selector, Set: req.FromSet}
	textA, textB := map[string]string{}, map[string]string{}
	before, err := loadSnapshot(ctx, req.From, req.Intent, opt, textA)
	if err != nil {
		return delta.Report{}, fmt.Errorf("workflow: %s: %w", req.From, err)
	}
	after := req.Current
	if after == nil {
		opt.Set = req.ToSet
		after, err = loadSnapshot(ctx, req.To, req.Intent, opt, textB)
		if err != nil {
			return delta.Report{}, fmt.Errorf("workflow: %s: %w", req.To, err)
		}
	} else {
		textB = after.runningConfigs
	}
	byKey, order := pairSwitches(before, after, req.Current != nil)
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
				changes, err := configDiff(ctx, a, b)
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

func pairSwitches(before, after *Fleet, useIdentity bool) (map[string]*delta.Pair, []string) {
	// A replacement device may reuse an address. Pair named inventory observations
	// by their persistent identities, including the management view.
	identities := func(f *Fleet) map[string]string {
		keys := map[string]string{}
		if useIdentity {
			for _, fr := range f.Freshness {
				d := fr.Device
				keys[d.Mgmt.String()] = cache.DeviceKey(d, d.Labels["view"])
			}
		}
		return keys
	}
	oldKeys, newKeys := identities(before), identities(after)
	byKey := map[string]*delta.Pair{}
	var order []string
	add := func(sw *device.Switch, later bool, ids map[string]string) {
		k := sw.Key()
		if id, ok := ids[k]; ok {
			k = id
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

// configDiff compares two running configurations block by block. ACL
// and route-map entries are order-sensitive; every line is masked.
func configDiff(ctx context.Context, a, b string) ([]diff.Change, error) {
	d := config.Cisco()
	docA, err := config.Parse(ctx, a, d, parse.Limits{})
	if err != nil {
		return nil, err
	}
	docB, err := config.Parse(ctx, b, d, parse.Limits{})
	if err != nil {
		return nil, err
	}
	changes := diff.Tree(docA, docB, diff.TreeOptions{
		Ordered: func(path []string) bool {
			return len(path) > 0 && (strings.HasPrefix(path[0], "ip access-list") || strings.HasPrefix(path[0], "ipv6 access-list"))
		},
	})
	for i := range changes {
		c := &changes[i]
		c.Line = d.Mask(c.Line)
		for j := range c.Block {
			c.Block[j] = d.Mask(c.Block[j])
		}
		for j := range c.Path {
			c.Path[j] = d.Mask(c.Path[j])
		}
	}
	return mergeMasked(changes), nil
}

// mergeMasked turns a removal and an addition that read the same once
// masked into one change: a secret (a key, a community) was changed.
func mergeMasked(changes []diff.Change) []diff.Change {
	key := func(c diff.Change) string { return strings.Join(c.Path, "\x00") + "\x00" + c.Line }
	added := map[string]int{}
	for i, c := range changes {
		if c.Kind == diff.KindAdded && strings.Contains(c.Line, "[REDACTED]") {
			added[key(c)] = i
		}
	}
	drop := map[int]bool{}
	for i := range changes {
		c := &changes[i]
		if c.Kind != diff.KindRemoved {
			continue
		}
		if j, ok := added[key(*c)]; ok && !drop[j] {
			c.Kind, c.LineB = diff.KindChanged, changes[j].LineB
			drop[j] = true
		}
	}
	out := changes[:0]
	for i, c := range changes {
		if !drop[i] {
			out = append(out, c)
		}
	}
	return out
}
