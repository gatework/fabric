package app

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

type domainTable struct {
	dim  evidence.Dimension
	body string
}

func domainRead(tb testing.TB, name string) string {
	tb.Helper()
	b, e := os.ReadFile("../../vendors/nxos/testdata/" + name)
	if e != nil {
		tb.Fatal(e)
	}
	return string(b)
}
func domainMember(tb testing.TB, no int, at time.Time, tables ...domainTable) environment.Member {
	tb.Helper()
	return domainMemberClocks(tb, no, at, nil, tables...)
}

func domainMemberClocks(tb testing.TB, no int, at time.Time, clocks map[evidence.Dimension]time.Time, tables ...domainTable) environment.Member {
	tb.Helper()
	d := nd.Device{ID: fmt.Sprintf("leaf-%d", no), Name: fmt.Sprintf("DC1-LEF%02d", no), Site: "dc1", Role: "leaf", Mgmt: netip.AddrFrom4([4]byte{198, 51, byte(100 + no/240), byte(no%240 + 10)}), Platform: nxos.Platform}
	c := capture.Capture{Host: d.Mgmt}
	cmd := ops.CommandSet{}
	var dims []evidence.Dimension
	for _, v := range tables {
		k, err := (nxos.Profile{}).Command(v.dim)
		if err != nil {
			tb.Fatal(err)
		}
		dims = append(dims, v.dim)
		cmd[v.dim] = []string{k}
		observed, ok := clocks[v.dim]
		if !ok {
			observed = at
		}
		c.Outputs = append(c.Outputs, capture.Output{Command: k, Raw: v.body, RecordedAt: observed, Identity: cache.IdentityMatched, CollectionID: "physical"})
	}
	rc := ops.Receipt(d, cmd, dims, c, cache.SourceCollected, nil)
	rc.Stored = true
	m, p, e := environment.AttestCommands(rc, c)
	if e != nil {
		tb.Fatal(e)
	}
	sw := rebuildSwitch(tb.Context(), environment.VerifiedMember{Member: m, Proofs: p})

	for _, v := range dims {
		if !sw.Has(v) {
			tb.Fatalf("%s %s incomplete", d.Name, v)
		}
	}
	IndexMember(&m, sw, p)
	return m
}
func domainPublish(tb testing.TB, root, id string, at time.Time, ms ...environment.Member) string {
	tb.Helper()
	if e := environment.Publish(tb.Context(), root, "lab", environment.Collection{Module: "fabric", ID: id, Started: at, Finished: at, Devices: ms}); e != nil {
		tb.Fatal(e)
	}
	return filepath.Join(root, "lab.sqlite")
}
func domainQuery(t *testing.T, db, action string, q InsightRequest) Insight {
	t.Helper()
	q.Environment = "lab"
	q.Limit = 100
	p, e := ReadInsight(testCaller(t, "domainor", false), db, action, q)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestMembershipTransitionsRequireSameBundle(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	at := time.Now().UTC().Add(-time.Minute)
	original := domainRead(t, "port_channels.txt")
	healthy := strings.Replace(original, "Eth1/5(s)", "Eth1/5(P)", 1)
	reassigned := strings.Replace(healthy, "10    Po10(", "20    Po20(", 1)
	var db string
	for i, body := range []string{original, healthy, reassigned} {
		when := at.Add(time.Duration(i) * time.Second)
		id := fmt.Sprintf("pc%d", i)
		db = domainPublish(t, root, id, when, domainMember(t, 1, when, domainTable{device.DimPortChannels, body}))
	}
	for id, want := range map[string]string{"pc1": "resolved", "pc2": "incomparable"} {
		p := domainQuery(t, db, "risk.compare", InsightRequest{Before: evaluationID("pc0", rules), After: evaluationID(id, rules)})
		if !slices.ContainsFunc(p.Findings, func(f Finding) bool {
			return f.Rule == string(check.RulePortChannelDown) && f.Subject.Kind == "port_channel_member" && f.Transition == want
		}) {
			t.Fatalf("expected %s for %s, got %+v", want, id, p.Findings)
		}
		if want == "incomparable" && slices.ContainsFunc(p.Findings, func(f Finding) bool { return f.Transition == "resolved" }) {
			t.Fatalf("new bundle restored the old link %+v", p.Findings)
		}
	}
}

func TestFrozenRulesAgainstSwitchCatalog(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	bgp := strings.NewReplacer("27w0d 2212", "27w0d 0", "I 65001 2212       1177       557        0          478        0", "I 65001 0          0          0          0          0          0").Replace(domainRead(t, "bgp.txt"))
	m := domainMember(t, 1, at, domainTable{device.DimConfig, domainRead(t, "leaf.cfg")}, domainTable{device.DimNVEVNIs, domainRead(t, "nve_vni.txt")}, domainTable{device.DimBGP, bgp},
		domainTable{device.DimNVEPeers, domainRead(t, "nve_peers.txt")}, domainTable{device.DimOSPF, domainRead(t, "ospf.txt")}, domainTable{device.DimVPC, domainRead(t, "vpc.txt")},
		domainTable{device.DimInterfaces, domainRead(t, "interfaces.txt")}, domainTable{device.DimPortChannels, domainRead(t, "port_channels.txt")}, domainTable{device.DimMACs, domainRead(t, "macs.txt")},
		domainTable{device.DimL2Routes, domainRead(t, "l2routes.txt")}, domainTable{device.DimMACIPs, domainRead(t, "macip_new.txt")}, domainTable{device.DimCDP, domainRead(t, "cdp.txt")})
	db := domainPublish(t, t.TempDir(), "catalog", at, m)
	checker, err := check.NewAssessor(assess.Policy{}, nxos.Profile{})
	if err != nil {
		t.Fatal(err)
	}
	sw := rebuildSwitch(t.Context(), environment.VerifiedMember{Member: m})
	baseline, err := checker.Switch(t.Context(), sw)
	if err != nil {
		t.Fatal(err)
	}
	failures := map[assess.RuleID]bool{}
	for _, finding := range baseline.Findings {
		failures[finding.Rule] = true
	}
	if !failures[check.RuleVNINotOperational] || !failures[check.RuleBGPNoPrefixes] {
		t.Fatal("expected absent VNI and zero prefixes")
	}
	for _, rule := range check.SwitchRules() {
		meta := rule.Meta()
		p := domainQuery(t, db, "risk.evaluate", InsightRequest{Collection: "catalog", Rule: string(meta.ID)})
		seen := false
		for _, f := range p.Findings {
			if f.Verdict == "fail" {
				seen = true
			}
			required := len(meta.Requires)
			if meta.ID == check.RuleSwitchScale {
				required = 1 + len(check.ScaleEvidence(f.Subject.Name))
			}
			if f.Severity != meta.Severity.String() || len(f.EvidenceIDs) < required {
				t.Errorf("missing support %s %+v", meta.ID, f)
			}
		}
		if seen != failures[meta.ID] || len(p.Findings) == 0 && p.GapCount == 0 {
			t.Errorf("rule %s want failure %v got %+v", meta.ID, failures[meta.ID], p)
		}
	}
	for _, rule := range check.FabricRules() {
		meta := rule.Meta()
		p := domainQuery(t, db, "risk.evaluate", InsightRequest{Collection: "catalog", Rule: string(meta.ID)})
		if !slices.ContainsFunc(p.Gaps, func(g Gap) bool { return g.Code == "regional_evidence_required" }) {
			t.Errorf("region %s missing proof %+v", meta.ID, p)
		}
	}
	_, err = ReadInsight(testCaller(t, "auditor", false), db, "risk.evaluate", InsightRequest{Environment: "lab", Collection: "catalog", Rule: "fabric.unknown"})
	if !errors.Is(err, op.ErrArguments) {
		t.Fatalf("unknown rule %v", err)
	}
}

func TestRuleCoverageAndPositiveRecovery(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	root := t.TempDir()
	config := domainTable{device.DimConfig, domainRead(t, "leaf.cfg")}
	runtime := domainTable{device.DimNVEVNIs, domainRead(t, "nve_vni.txt")}
	bgp := domainTable{device.DimBGP, domainRead(t, "bgp.txt")}
	db := domainPublish(t, root, "absent", at, domainMember(t, 1, at, config, runtime, bgp))
	at = at.Add(time.Second)
	domainPublish(t, root, "missing", at, domainMember(t, 1, at, config, bgp))
	at = at.Add(time.Second)
	runtime.body += "nve1 10200 UnicastBGP Up CP L2 [200] SA\n"
	domainPublish(t, root, "fixed", at, domainMember(t, 1, at, config, runtime, bgp))
	for id, want := range map[string]string{"absent": "fail", "missing": "unknown", "fixed": "pass"} {
		p := domainQuery(t, db, "risk.evaluate", InsightRequest{Collection: id, Rule: string(check.RuleVNINotOperational), VNI: 10200})
		if len(p.Findings) != 1 || p.Findings[0].Verdict != want || id == "missing" && p.GapCount == 0 {
			t.Fatalf("outcome %s %+v", id, p)
		}
	}
	prefixes := domainQuery(t, db, "risk.evaluate", InsightRequest{Collection: "fixed", Rule: string(check.RuleBGPNoPrefixes)})
	if len(prefixes.Findings) != 1 || prefixes.Findings[0].Verdict != "pass" {
		t.Fatal(prefixes)
	}
	result := domainQuery(t, db, "risk.compare", InsightRequest{Before: evaluationID("absent", rules), After: evaluationID("fixed", rules)})
	if !slices.ContainsFunc(result.Findings, func(f Finding) bool {
		return f.Rule == string(check.RuleVNINotOperational) && f.Subject.Scope.VNI == 10200 && f.Transition == "resolved" && len(f.EvidenceIDs) == 4
	}) {
		t.Fatalf("recovery lacks its proofs %+v", result.Findings)
	}
}

func TestArchivedRulesCoverLegacyCatalog(t *testing.T) {
	t.Parallel()
	descriptors := ArchivedRules()
	ids := check.RuleIDs()
	if len(descriptors) != len(ids)+1 {
		t.Fatalf("%d rules for %d legacy IDs", len(descriptors), len(ids))
	}
	for i, d := range descriptors {
		if !validRule(d.ID) || d.Version != rules || d.Title == "" || d.Severity == "" || d.SubjectKind == "" || d.Requirement == "" || len(d.Dimensions) == 0 || i > 0 && descriptors[i-1].ID >= d.ID {
			t.Fatalf("invalid descriptor %+v", d)
		}
	}
	for _, id := range ids {
		if !validRule(string(id)) {
			t.Fatalf("missing rule %s", id)
		}
	}
	descriptors[0].Dimensions[0] = "edited"
	if ArchivedRules()[0].Dimensions[0] == "edited" {
		t.Fatal("catalog dimensions were shared")
	}
}
