package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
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
	if !strings.Contains(out, `"code":"intent_missing"`) || strings.Contains(diag, "operation_failed") {
		t.Fatalf("missing intent diagnostic: %s %s", out, diag)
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

func TestConfiguredDiagramOnlyPairsUniquePorts(t *testing.T) {
	t.Parallel()
	member := func(name, addr string, role fabric.Role) *device.Switch {
		sw := &device.Switch{Name: name, Role: role, Config: &device.Config{Interfaces: map[string]device.Interface{
			"Ethernet1/1": {Kind: device.KindEthernet, Addresses: []netip.Prefix{netip.MustParsePrefix(addr)}},
		}}}
		sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete)
		return sw
	}
	members := []*device.Switch{member("spine1", "192.0.2.0/31", fabric.RoleSpine), member("spine2", "192.0.2.2/31", fabric.RoleSpine), member("leaf", "192.0.2.1/31", fabric.RoleLeaf)}
	var out bytes.Buffer
	a := topology.Observe("lab", members, false)
	printObservedDiagram(&out, a, members, topologyView{})
	for _, s := range []string{"配置推断", "spine1", "spine2", "leaf", "┣", "Eth1/1", "┄", "上行数量不对称 1/0", "状态未知"} {
		if !strings.Contains(out.String(), s) {
			t.Fatalf("missing %s in %s", s, &out)
		}
	}
	if len(a.Links) != 0 || len(a.Neighbors) != 0 {
		t.Fatal("configuration promoted to observation")
	}
	if links := configuredLinks(members); len(links) != 1 || links[0].Switch != "leaf" || links[0].Peer != "spine1" || links[0].Port != "Eth1/1" {
		t.Fatal(links)
	}
	duplicateName := append(slices.Clone(members), member("leaf", "198.51.100.1/31", fabric.RoleLeaf))
	if len(configuredPeers(duplicateName)) != 0 {
		t.Fatal("paired duplicate switch name")
	}
	members = append(members, member("duplicate", "192.0.2.1/31", fabric.RoleLeaf))
	if len(configuredPeers(members)) != 0 {
		t.Fatal("ambiguous subnet paired")
	}
}

func TestTopologyGroupsParallelUplinks(t *testing.T) {
	t.Parallel()
	peers := map[string][]diagramEnd{
		"border": {
			{name: "s1", port: "Eth1/51", remote: "Eth1/34"},
			{name: "s2", port: "Eth1/50", remote: "Eth1/35"},
			{name: "s1", port: "Eth1/49", remote: "Eth1/35"},
		},
	}
	issues := newTopologyTable("范围", "问题与待核实项")
	table := spineTable([]*device.Switch{{Name: "border"}}, []string{"s1", "s2"}, peers, issues)
	var out bytes.Buffer
	issues.render(&out, "")
	table.render(&out, "")
	if table.Len() != 1 || issues.Len() != 1 || !strings.Contains(out.String(), "s1 2 条，s2 1 条") ||
		!strings.Contains(out.String(), "Eth1/49 → Eth1/35, Eth1/51 → Eth1/34") || !strings.Contains(out.String(), "Eth1/50 → Eth1/35") {
		t.Fatalf("parallel uplinks: %s", &out)
	}
}

func TestObservedTopologySeparatesDownFromUnknown(t *testing.T) {
	t.Parallel()
	a := topology.Audit{
		Source: "lldp", Observed: []string{"leaf", "empty"}, Unobserved: []string{"missing"},
		Neighbors: []topology.Neighbor{
			{Switch: "leaf", Port: "Ethernet1/1", LocalState: "down", Redacted: true, Device: "hidden", RemotePort: "secret"},
			{Switch: "leaf", Port: "Ethernet1/2", LocalState: "unknown", Device: "peer"},
		},
	}
	var out bytes.Buffer
	printObservedTables(&out, a, []*device.Switch{{Name: "leaf"}, {Name: "empty"}, {Name: "missing"}})
	for _, want := range []string{"问题与待核实项", "leaf Eth1/1", "本端端口为 down", "1 条邻居记录的本端状态未知", "邻居表为空", "1 台缺少邻居表", "远端身份已隐藏", "peer"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %s", want, &out)
		}
	}
	for _, bad := range []string{"leaf Eth1/2", "hidden", "secret", "配置推断"} {
		if strings.Contains(out.String(), bad) {
			t.Fatalf("unexpected %q in %s", bad, &out)
		}
	}
}

func TestTopologyTableBorders(t *testing.T) {
	t.Parallel()
	table := newTopologyTable("设备", "端口")
	table.Add("leaf1", "Eth1/1")
	table.Add("边界", "")
	var out bytes.Buffer
	table.render(&out, "  ")
	const want = `  +-------+--------+
  | 设备  | 端口   |
  +-------+--------+
  | leaf1 | Eth1/1 |
  | 边界  | -      |
  +-------+--------+
`
	if out.String() != want {
		t.Fatalf("unexpected topology table:\n%s", &out)
	}
}

func TestObservedBusesAndNeighborTree(t *testing.T) {
	t.Parallel()
	members := []*device.Switch{{Name: "sp1", Role: fabric.RoleSpine}, {Name: "sp2", Role: fabric.RoleSpine}, {Name: "leaf1", Role: fabric.RoleLeaf}, {Name: "leaf2", Role: fabric.RoleLeaf}}
	for _, sw := range members[2:] {
		sw.Config = &device.Config{VPC: &device.VPCDomain{ID: 12}}
		sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete)
	}
	a := topology.Audit{Region: "lab", Source: "lldp", Observed: []string{"sp1", "sp2", "leaf1"}, Neighbors: []topology.Neighbor{
		{Switch: "sp1", Port: "Eth1/2", Device: "leaf1", RemotePort: "Eth1/49", LocalState: "up", Speed: "100G"},
		{Switch: "leaf1", Port: "Eth1/49", Device: "sp1", RemotePort: "Eth1/2", LocalState: "up", Speed: "100G"},
		{Switch: "leaf1", Port: "Eth1/50", Device: "sp2", RemotePort: "Eth1/3", LocalState: "down", Speed: "40G"},
		{Switch: "leaf1", Port: "Eth1/7", Device: "private", RemotePort: "secret", Redacted: true, LocalState: "unknown"},
	}}
	var out bytes.Buffer
	printObservedDiagram(&out, a, members, topologyView{})
	for _, want := range []string{"sp1（下联 1）", "sp2（下联 1）", "┣", "┫", "━ 100G", "✗ down", "┐ vPC 12", "┘", "速率不对称 100G/40G", "└── Eth1/7", "远端身份已隐藏"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %s", want, &out)
		}
	}
	if strings.Contains(out.String(), "private") || strings.Contains(out.String(), "secret") || strings.Count(out.String(), "Eth1/49") != 1 {
		t.Fatal(out.String())
	}
}

func TestIntentDiagramShowsParallelFailureAndUnknownLayers(t *testing.T) {
	t.Parallel()
	first := topology.LinkCheck{A: fabric.LinkEnd{Switch: "leaf", Interface: "Ethernet1/49"}, B: fabric.LinkEnd{Switch: "sp1", Interface: "Ethernet1/9"}, State: topology.StateOK}
	second := topology.LinkCheck{A: fabric.LinkEnd{Switch: "sp1", Interface: "Ethernet1/10"}, B: fabric.LinkEnd{Switch: "leaf", Interface: "Ethernet1/51"}, State: topology.StateOK, Diagnosis: &topology.Diagnosis{Fault: topology.LayerRouting}}
	a := topology.Audit{Spines: []string{"sp1", "sp2"}, VTEPs: []string{"leaf"}, Links: []topology.LinkCheck{first, second}, Cells: map[string]topology.State{"leaf|sp1": topology.StateOK}}
	var out bytes.Buffer
	printRegionDiagram(&out, a)
	for _, want := range []string{"Eth1/49", "Eth1/51", "Eth1/10", "✗ 路由", "OSPF 未 FULL", "┄ ?"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, &out)
		}
	}
	if strings.Contains(linkGlyph(first, topology.Session{}, ""), "━") {
		t.Error("unverified layers drawn healthy")
	}
	out.Reset()
	printMatrix(&out, a)
	if cell(topology.StateOK, true, a.Links) != "✗" || cell(topology.StateOK, true, a.Links[:1]) != "?" {
		t.Errorf("failure shown as healthy: %s", &out)
	}
}

func TestObservedConflictingAdvertisements(t *testing.T) {
	t.Parallel()
	members := []*device.Switch{{Name: "sp1", Role: fabric.RoleSpine}, {Name: "sp2", Role: fabric.RoleSpine}, {Name: "leaf", Role: fabric.RoleLeaf}}
	a := topology.Audit{Source: "lldp", Observed: []string{"sp1", "sp2", "leaf"}, Neighbors: []topology.Neighbor{
		{Switch: "leaf", Port: "Eth1/1", Device: "sp1", RemotePort: "Eth1/3", LocalState: "up"},
		{Switch: "sp1", Port: "Eth1/3", Device: "leaf", RemotePort: "Eth1/1", LocalState: "up"},
		{Switch: "sp2", Port: "Eth1/4", Device: "leaf", RemotePort: "Eth1/1", LocalState: "up"},
	}}
	var out bytes.Buffer
	printObservedDiagram(&out, a, members, topologyView{})
	if strings.Count(out.String(), "邻接冲突") != 2 || strings.Contains(out.String(), "━ up") {
		t.Fatal(out.String())
	}
}

func TestDiagramRejectsAmbiguousIdentityAndNonHost(t *testing.T) {
	t.Parallel()
	for _, prefix := range []string{"192.0.2.0/30", "192.0.2.3/30"} {
		if _, ok := diagramPrefix(device.Interface{Kind: device.KindEthernet, Addresses: []netip.Prefix{netip.MustParsePrefix(prefix)}}); ok {
			t.Errorf("invalid host %s", prefix)
		}
	}
}

func TestObservedMatrixAndManagementVisibility(t *testing.T) {
	t.Parallel()
	members := []*device.Switch{{Name: "s1", Role: fabric.RoleSpine}, {Name: "s2", Role: fabric.RoleSpine}, {Name: "leaf", Role: fabric.RoleLeaf}}
	a := topology.Audit{Source: "lldp", Observed: []string{"leaf"}, Neighbors: []topology.Neighbor{
		{Switch: "leaf", Port: "Eth1/49", Device: "s1", RemotePort: "Eth1/1", LocalState: "up"},
		{Switch: "leaf", Port: "mgmt0", Device: "admin-switch", RemotePort: "Eth1/2", LocalState: "up"},
	}}
	for _, verbose := range []bool{false, true} {
		var out bytes.Buffer
		printObservedDiagram(&out, a, members, topologyView{matrix: true, verbose: verbose})
		if !strings.Contains(out.String(), "邻接记录数量") || strings.Contains(out.String(), "admin-switch") != verbose || strings.Contains(out.String(), "━ up") {
			t.Fatal(out.String())
		}
	}
}

func TestObservedUnknownRollup(t *testing.T) {
	t.Parallel()
	members := []*device.Switch{{Name: "leaf1"}, {Name: "leaf2"}, {Name: "leaf3"}, {Name: "leaf4"}}
	for _, detail := range []bool{false, true} {
		var out bytes.Buffer
		printObservedDiagram(&out, topology.Audit{Region: "lab"}, members, topologyView{detail: detail})
		if strings.Contains(out.String(), "leaf1") != detail || strings.Contains(out.String(), "4 台无可展示") == detail {
			t.Fatal(out.String())
		}
	}
}
