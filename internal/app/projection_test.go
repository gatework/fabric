package app

import (
	"net/netip"
	"os"
	"path/filepath"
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
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

func serviceCapture(t *testing.T, at time.Time, config, active, port string) environment.VerifiedMember {
	t.Helper()
	template, err := os.ReadFile("../../vendors/nxos/testdata/vpc_ready.txt")
	if err != nil {
		t.Fatal(err)
	}
	vpc := strings.NewReplacer("Enabled", "Disabled", "Po100", port).Replace(string(template))
	cfg := "hostname SECRET-HOST\nvpc domain 10\ninterface port-channel100\n  vpc peer-link\ninterface port-channel10\n  vpc 10\ninterface nve1\nvlan 100\n" + config
	run := "Interface VNI Multicast-group State Mode Type [BD/VRF] Flags\nnve1 " + active + " UnicastBGP Up CP L2 [100] SA\n"
	return serviceObservation(t, at, cfg, vpc, run)
}

func serviceObservation(t *testing.T, at time.Time, cfg, vpc, run string) environment.VerifiedMember {
	t.Helper()
	d := nd.Device{ID: "leaf-0", Name: "SECRET-HOST", Site: "dc1", Mgmt: netip.MustParseAddr("192.0.2.10"), Platform: nxos.Platform}
	c := capture.Capture{Host: d.Mgmt}
	commands := ops.CommandSet{}
	dims := []evidence.Dimension{device.DimConfig, device.DimVPC, device.DimNVEVNIs}
	for i, body := range []string{cfg, vpc, run} {
		probe, err := (nxos.Profile{}).Command(dims[i])
		if err != nil {
			t.Fatal(err)
		}
		commands[dims[i]] = []string{probe}
		c.Outputs = append(c.Outputs, capture.Output{Command: probe, Raw: body, RecordedAt: at, Identity: cache.IdentityMatched, CollectionID: "physical"})
	}
	rc := ops.Receipt(d, commands, dims, c, cache.SourceCollected, nil)
	rc.Stored = true
	m, proofs, err := environment.AttestCommands(rc, c)
	if err != nil {
		t.Fatal(err)
	}
	return environment.VerifiedMember{Member: m, Proofs: proofs}
}

func TestVirtualPeerLinkProjectionAndRecovery(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	now := time.Now().UTC().Add(-5 * time.Minute)
	template, err := os.ReadFile("../../vendors/nxos/testdata/vpc_ready.txt")
	if err != nil {
		t.Fatal(err)
	}
	const cfg = "hostname SECRET-HOST\nvpc domain 10\n" +
		"  virtual peer-link destination 192.0.2.12 source 192.0.2.11 dscp 56\n" +
		"interface port-channel100\n  vpc peer-link\n  no shutdown\ninterface port-channel10\n  vpc 10\n"
	const run = "Interface VNI Multicast-group State Mode Type [BD/VRF] Flags\nnve1 10100 UnicastBGP Up CP L2 [100] SA\n"
	publish := func(id, body string) string {
		t.Helper()
		now = now.Add(time.Minute)
		config := cfg
		if id == "unbound" {
			config = strings.Replace(cfg, "  vpc 10\n", "  vpc 11\n", 1)
		}
		m := serviceObservation(t, now, config, body, run)
		IndexMember(&m.Member, rebuildSwitch(ctx, m), m.Proofs)
		c := environment.Collection{Module: "fabric", ID: id, Started: now, Finished: now, Devices: []environment.Member{m.Member}}
		if err := environment.Publish(ctx, root, "lab", c); err != nil {
			t.Fatal(err)
		}
		return evaluationID(id, rules)
	}
	body := string(template)
	before := publish("degraded", strings.Replace(body, "up     success", "down*  success", 1))
	publish("fault", strings.Replace(body, "Per-vlan consistency status       : success", "Per-vlan consistency status       : failed", 1))
	publish("unverified", strings.Replace(body, "1     Po100  up     1,100-101,999", "", 1))
	unbound := publish("unbound", body)
	after := publish("healthy", body)
	for _, tc := range []struct {
		id, verdict string
		rule        assess.RuleID
	}{
		{"degraded", "pass", check.RuleVPCUnhealthy},
		{"degraded", "fail", check.RuleVPCMemberDegraded},
		{"fault", "fail", check.RuleVPCUnhealthy},
		{"unverified", "unknown", check.RuleVPCUnhealthy},
		{"unbound", "unknown", check.RuleVPCMemberDegraded},
		{"unbound", "unknown", check.RuleVPCMemberUnhealthy},
		{"unbound", "unknown", check.RuleVPCUnhealthy},
		{"healthy", "pass", check.RuleVPCUnhealthy},
		{"healthy", "pass", check.RuleVPCMemberDegraded},
	} {
		q := InsightRequest{Collection: tc.id, Environment: "lab", Rule: string(tc.rule)}
		page, err := ReadInsight(ctx, path, "risk.evaluate", q)
		if err != nil || len(page.Findings) != 1 || page.Findings[0].Verdict != tc.verdict {
			t.Fatalf("%s %s, got %+v, %v", tc.id, tc.rule, page.Findings, err)
		}
	}
	q := InsightRequest{Environment: "lab", Before: before, After: after, Rule: string(check.RuleVPCMemberDegraded)}
	page, err := ReadInsight(ctx, path, "risk.compare", q)
	if err != nil || len(page.Findings) != 1 || page.Findings[0].Transition != "resolved" || len(page.Findings[0].EvidenceIDs) != 4 {
		t.Fatalf("healthy local member failed to resolve the degradation: %+v, %v", page.Findings, err)
	}
	q.After = unbound
	page, err = ReadInsight(ctx, path, "risk.compare", q)
	if err != nil || len(page.Findings) != 1 || page.Findings[0].Transition == "resolved" {
		t.Fatalf("unbound local member resolved the degradation: %+v, %v", page.Findings, err)
	}
}

func TestProjectionChecksConfigurationAgainstRuntime(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	now := time.Now().UTC().Add(-5 * time.Minute)
	publishService := func(id string, at time.Time, config, active, port string, partial bool) string {
		t.Helper()
		m := serviceCapture(t, at, config, active, port)
		if partial {
			m.Receipt.Dimensions[0].Status = evidence.StatusPartial
		}
		IndexMember(&m.Member, rebuildSwitch(ctx, m), m.Proofs)
		c := environment.Collection{Module: "fabric", ID: id, Started: at, Finished: at, Devices: []environment.Member{m.Member}}
		if err := environment.Publish(ctx, root, "lab", c); err != nil {
			t.Fatal(err)
		}
		return evaluationID(id, rules)
	}
	const config = "  vn-segment 10100\n"
	before := publishService("broken", now, config, "10101", "Po101", false)
	after := publishService("fixed", now.Add(time.Minute), config, "10100", "Po100", false)
	publishService("partial", now.Add(2*time.Minute), config, "10100", "Po100", true)
	publishService("runtime-only", now.Add(3*time.Minute), "", "10100", "Po100", false)
	for _, rule := range []string{string(check.RuleVPCUnhealthy), "segment_mapping_conflict"} {
		for id, want := range map[string]string{"broken": "fail", "fixed": "pass", "partial": "unknown"} {
			q := InsightRequest{Collection: id, Environment: "lab", Rule: rule}
			r, err := ReadInsight(ctx, path, "risk.evaluate", q)
			if err != nil || len(r.Findings) != 1 || r.Findings[0].Verdict != want || len(r.Findings[0].EvidenceIDs) != 2 {
				t.Fatalf("collection %s rule %s expected %s: %+v, %v", id, rule, want, r.Findings, err)
			}
		}
	}
	r, err := ReadInsight(ctx, path, "risk.compare", InsightRequest{Environment: "lab", Before: before, After: after})
	if err != nil {
		t.Fatal(err)
	}
	resolved := map[string]bool{}
	for _, f := range r.Findings {
		if f.Transition == "resolved" {
			resolved[f.Rule] = len(f.EvidenceIDs) == 4
		}
	}
	if !resolved[string(check.RuleVPCUnhealthy)] || !resolved["segment_mapping_conflict"] {
		t.Fatalf("unconfirmed recovery %+v", r.Findings)
	}
	r, err = ReadInsight(ctx, path, "relation.list", InsightRequest{Environment: "lab", Collection: "runtime-only", Predicate: "mapped_to"})
	if err != nil || len(r.Relations) != 0 {
		t.Fatalf("inferred a configuration edge from runtime %+v, %v", r.Relations, err)
	}
	r, err = ReadInsight(ctx, path, "vpc.inspect", InsightRequest{Environment: "lab", Collection: "fixed", Attribute: "active_vlans"})
	if err != nil || len(r.Facts) != 2 {
		t.Fatalf("missing VLAN evidence %+v, %v", r.Facts, err)
	}
}

func TestCommandProofRejectsAmbiguousOrDegradedConfig(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(*environment.VerifiedMember)
	}{
		{"storage", func(m *environment.VerifiedMember) { m.Receipt.StorageFailure = failure.CodeStorage }},
		{"partial commands", func(m *environment.VerifiedMember) {
			m.Receipt.Dimensions[0].Dimension = "commands"
			m.Receipt.Dimensions[0].Status = evidence.StatusPartial
		}},
		{"duplicate", func(m *environment.VerifiedMember) {
			m.Capture.Outputs = append(m.Capture.Outputs, m.Capture.Outputs[0])
			m.Proofs = append(m.Proofs, m.Proofs[0])
		}},
		{"fallback", func(m *environment.VerifiedMember) { m.Proofs[0].Source = cache.SourceFallback }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := serviceCapture(t, time.Now().UTC(), "  vn-segment 10100\n", "10100", "Po100")
			sw := rebuildSwitch(t.Context(), m)
			tc.mutate(&m)
			p, _ := commandProof(&m.Member, sw, m.Proofs, device.DimConfig)
			if p.quality == "complete" {
				t.Fatalf("unsafe evidence accepted %+v", p)
			}
		})
	}
}

func TestPreviewUsesTwoPinnedConfigurations(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	at := time.Now().UTC().Add(-time.Minute)
	root := t.TempDir()
	c := environment.Collection{ID: "preview", Module: "fabric", Started: at, Finished: at}
	raw, err := os.ReadFile("../../vendors/nxos/testdata/leaf.cfg")
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := (nxos.Profile{}).Command(device.DimConfig)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"DC1-LEF01", "LEAF-B"} {
		d := nd.Device{ID: name, Name: name, Site: "west", Role: "leaf", Platform: nxos.Platform, Mgmt: netip.AddrFrom4([4]byte{198, 51, 100, byte(11 + i)})}
		body := strings.ReplaceAll(string(raw), "DC1-LEF01", name)
		body = strings.Replace(body, "198.51.100.11/24", d.Mgmt.String()+"/24", 1)
		if i == 1 {
			body = strings.Replace(body, "  ip address 10.10.100.1/24\n", "", 1)
		}
		obs := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: cmd, Raw: body, RecordedAt: at, CollectionID: "observed", Identity: cache.IdentityMatched}}}
		rc := ops.Receipt(d, ops.CommandSet{device.DimConfig: {cmd}}, []evidence.Dimension{device.DimConfig}, obs, cache.SourceCollected, nil)
		rc.Stored = true
		m, proofs, err := environment.AttestCommands(rc, obs)
		if err != nil {
			t.Fatal(err)
		}
		IndexMember(&m, rebuildSwitch(ctx, environment.VerifiedMember{Member: m, Proofs: proofs}), proofs)
		c.Devices = append(c.Devices, m)
	}
	if err := environment.Publish(ctx, root, "lab", c); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "lab.sqlite")
	objects, err := ReadInsight(ctx, path, "object.resolve", InsightRequest{Environment: "lab", Collection: c.ID, Kind: "switch"})
	if err != nil || len(objects.Objects) != 2 {
		t.Fatal(objects, err)
	}
	q := InsightRequest{Environment: "lab", Collection: c.ID, Source: objects.Objects[0].ID, Target: objects.Objects[1].ID, Change: "svi_gateway_add", VNI: 10100}
	p, err := ReadInsight(ctx, path, "change.preview", q)
	if err != nil || p.Preview == nil || p.Preview.Disposition != "unverified" || p.Coverage != "partial" || p.Preview.VLAN != 100 || len(p.Evidence) != 2 {
		t.Fatalf("preview %+v, evidence %v, error %v", p.Preview, p.Evidence, err)
	}
	foreign, err := ReadInsight(testCaller(t, "reader", false), path, "change.preview", q)
	if err != nil || foreign.Preview != nil || len(foreign.Evidence) > 0 || foreign.Coverage != "missing" {
		t.Fatal(foreign, err)
	}
}
