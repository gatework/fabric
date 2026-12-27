package nxos

import (
	"context"
	"strings"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/diff"
	"github.com/gatework/netops/v2/parse"
)

// ConfigDiff compares two running configurations block by block. ACL
// and route-map entries are order-sensitive; every line is masked.
func ConfigDiff(ctx context.Context, d config.Dialect, a, b string) ([]diff.Change, error) {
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
