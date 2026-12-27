package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/netops/v2/cache"
)

func TestTopologyIncompleteNeverPrintsSuccess(t *testing.T) {
	t.Parallel()
	a := topology.Audit{Region: "test", Links: []topology.LinkCheck{{State: topology.StateUnknown}}, Uplinks: []topology.Uplinks{{Switch: "a", Redundancy: topology.RedundancyUnknown}}}
	if !topologyIncomplete(a) {
		t.Fatal("unknown declared healthy")
	}
	var out bytes.Buffer
	printTopology(&out, []topology.Audit{a}, topologyView{}, topologyIncomplete(a))
	if strings.Contains(out.String(), "全部互联逐层验证通过") {
		t.Fatal(out.String())
	}
	code, s, _ := runCLI(t, "topology", "<capture>", snapshotDir(t), "--intent", testIntent, "--region", "nonexistent")
	if code == ExitOK || strings.Contains(s, "验证通过") {
		t.Fatalf("empty scope healthy: %d %s", code, s)
	}
}

func TestOnlySwitchNarrowsEverySection(t *testing.T) {
	t.Parallel()
	a := topology.Audit{
		Region: "site", Links: []topology.LinkCheck{{A: fabric.LinkEnd{Switch: "leaf"}, B: fabric.LinkEnd{Switch: "spine"}}},
		Neighbors: []topology.Neighbor{{Switch: "leaf"}, {Switch: "unrelated"}},
		VPCPairs:  []topology.VPCPair{{Switches: [2]string{"unrelated", "other"}}},
		VTEPs:     []string{"leaf", "unrelated"}, Spines: []string{"spine", "unrelated"},
		Uplinks:    []topology.Uplinks{{Switch: "leaf", Role: fabric.RoleLeaf}, {Switch: "unrelated"}},
		Unobserved: []string{"unrelated"}, Unmeshed: []string{"unrelated ↔ spine"},
		SpineLoads: []topology.SpineLoad{{Switch: "unrelated"}},
		Cells:      map[string]topology.State{"leaf|spine": topology.StateOK, "unrelated|spine": topology.StateMissing},
	}
	got := onlySwitch([]topology.Audit{a}, "leaf")
	b, err := json.Marshal(got)
	if err != nil || len(got) != 1 || strings.Contains(string(b), "unrelated") || len(got[0].Cells) != 1 || len(a.Cells) != 2 {
		t.Fatalf("bad view %s %v", b, err)
	}
}

func TestTopologySamplingSkewIgnoresConfiguration(t *testing.T) {
	t.Parallel()
	now := time.Now()
	sample := func(at time.Time) cache.Freshness {
		return cache.Freshness{Receipt: &cache.Receipt{Dimensions: []cache.DimensionReceipt{
			{Dimension: "configuration", Commands: []cache.CommandReceipt{{ObservedAt: now.Add(-time.Hour)}}},
			{Dimension: "cdp", Commands: []cache.CommandReceipt{{ObservedAt: at}}},
		}}}
	}
	f := &fleet.Fleet{Freshness: []cache.Freshness{sample(now), sample(now.Add(-5 * time.Minute))}}
	if f.RuntimeSkewed() {
		t.Fatal("configuration age included in runtime skew")
	}
	f.Freshness = append(f.Freshness, sample(now.Add(-6*time.Minute)))
	if !f.RuntimeSkewed() {
		t.Fatal("inconsistent runtime window accepted")
	}
}

func TestTopologyDoesNotTrustStaleFallbackOrLoseIsolatedSpine(t *testing.T) {
	t.Parallel()
	stale := cache.Freshness{}
	stale.Stale = append(stale.Stale, "cdp")
	if !degradedTopologySource(stale) || !degradedTopologySource(cache.Freshness{Receipt: &cache.Receipt{Source: cache.SourceFallback}}) {
		t.Fatal("accepted incomplete source")
	}
	a := topology.Audit{Region: "site", Spines: []string{"spine", "another"}, Neighbors: []topology.Neighbor{{Switch: "spine"}, {Switch: "another"}}}
	out := onlySwitch([]topology.Audit{a}, "spine")
	if len(out) != 1 || len(out[0].Neighbors) != 1 || len(out[0].Spines) != 1 || !topologyIncomplete(out[0]) {
		t.Fatalf("isolated switch: %+v", out)
	}
}
