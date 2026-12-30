package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/netops/v2/cache"
)

func TestTopologyWithoutIntentIsScopedAndIncomplete(t *testing.T) {
	t.Parallel()
	dir := snapshotDir(t)
	for _, ip := range []string{"198.51.100.11", "198.51.100.12"} {
		base := filepath.Join(dir, ip, "04-show-cdp-neighbors-detail")
		data := "Device ID:other.example.com\nInterface: Ethernet1/10, Port ID (outgoing port): Ethernet1/99\n"
		if err := os.WriteFile(base+".txt", []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		meta := `{"command":"show cdp neighbors detail","recorded_at":"2026-01-01T00:00:00Z"}`
		if err := os.WriteFile(base+".json", []byte(meta), 0600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, diag := runCLI(t, "topology", "<capture>", dir, "--json", "--switch", "DC1-LEF01")
	var got struct {
		Result []struct {
			Source, Expectations string
			Observed             []string
			Neighbors            []struct {
				Redacted bool
				Local    string `json:"local_state"`
			}
		}
		Freshness []cache.Freshness
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != ExitIncomplete || len(got.Result) != 1 || len(got.Freshness) != 1 {
		t.Fatalf("observation code=%d err=%v out=%s diag=%s", code, err, out, diag)
	}
	a := got.Result[0]
	if a.Source != "cdp" || a.Expectations != "unknown" || len(a.Observed) != 1 || a.Observed[0] != "DC1-LEF01" ||
		len(a.Neighbors) != 1 || !a.Neighbors[0].Redacted || a.Neighbors[0].Local != "unknown" {
		t.Fatalf("missing observation or implied verdict: %s", out)
	}
	for _, hidden := range []string{"other", "1/99", "198.51.100.12", "DC1-LEF02"} {
		if strings.Contains(out+diag, hidden) {
			t.Fatalf("out-of-scope data %q leaked: %s %s", hidden, out, diag)
		}
	}
	code, out, diag = runCLI(t, "topology", "<capture>", dir)
	if code != ExitIncomplete || !strings.Contains(out, "CDP 实测") || !strings.Contains(out, "冗余未知") || !strings.Contains(out, "other") {
		t.Fatalf("observation code=%d out=%s diag=%s", code, out, diag)
	}
	_, out, diag = runCLI(t, "topology", "<capture>", dir, "--region", "invalid")
	if strings.Contains(out+diag, "DC1-") {
		t.Fatalf("invalid region leaked an observation: %s %s", out, diag)
	}
	var stdout, stderr bytes.Buffer
	e := testEnv(&stdout, &stderr)
	e.linked = true
	code = runFixture(t, []string{"topology", "<capture>", dir, "--json"}, e)
	if code != ExitIncomplete || !strings.Contains(stdout.String(), `"redacted":true`) || strings.Contains(stdout.String()+stderr.String(), "other") {
		t.Fatalf("linked scope code=%d out=%s diag=%s", code, stdout.String(), stderr.String())
	}
}

func TestTopologyIncompleteNeverPrintsSuccess(t *testing.T) {
	t.Parallel()
	a := topology.Audit{Region: "test", Links: []topology.LinkCheck{{State: topology.StateUnknown}}, Uplinks: []topology.Uplinks{{Switch: "a", Redundancy: topology.RedundancyUnknown}}}
	if !topologyIncomplete(a) {
		t.Fatal("unknown declared healthy")
	}
	var out bytes.Buffer
	printTopology(newTopology(env{}), &out, []topology.Audit{a}, topologyView{}, topologyIncomplete(a))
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
