package app

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

func TestCapacityNeedsNewPeerEvidence(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	root := t.TempDir()
	cfg := domainTable{device.DimConfig, "hostname DC1-LEF01\ninterface nve1\n"}
	var peers strings.Builder
	peers.WriteString("Interface Peer-IP State LearnType Uptime Router-Mac\n")
	for i := 1; i <= 205; i++ {
		fmt.Fprintf(&peers, "nve1 10.0.1.%d Up CP 27w0d 5254.0000.0001\n", i)
	}
	var path string
	for i, batch := range []string{"over", "absent", "reused", "restored"} {
		when := at.Add(time.Second * time.Duration(i))
		tables := []domainTable{cfg}
		if i != 1 {
			tables = append(tables, domainTable{device.DimNVEPeers, peers.String()})
		}
		var clocks map[evidence.Dimension]time.Time
		if batch == "reused" {
			clocks = map[evidence.Dimension]time.Time{device.DimNVEPeers: at}
		}
		path = domainPublish(t, root, batch, when, domainMemberClocks(t, 1, when, clocks, tables...))
		if i == 0 {
			peers.Reset()
			peers.WriteString("Interface Peer-IP State LearnType Uptime Router-Mac\nnve1 10.0.1.1 Up CP 27w0d 5254.0000.0001\n")
		}
		scan, err := ScanRisk(t.Context(), path, "lab", batch, true)
		if err != nil {
			t.Fatal(err)
		}
		if batch != "restored" && scan.Recovered != 0 {
			t.Errorf("%s peer table wrongly closed %d episodes", batch, scan.Recovered)
		}
		if batch == "restored" && scan.Recovered != 1 {
			t.Errorf("expected exactly one recovery, got %+v", scan)
		}
	}
	var target string
	for id, want := range map[string]string{"over": "fail", "absent": "unknown", "restored": "pass"} {
		p := domainQuery(t, path, "risk.evaluate", InsightRequest{Collection: id, Rule: string(check.RuleSwitchScale)})
		found := false
		for _, f := range p.Findings {
			if f.Subject.Name == "nve_peers" {
				found = true
				if f.Verdict != want || f.Subject.Kind != "capacity" || (target != "" && target != f.Subject.ID) {
					t.Fatalf("%s: %+v", id, f)
				}
				target = f.Subject.ID
			}
		}
		if !found {
			t.Fatalf("no NVE outcome for %s: %+v", id, p.Findings)
		}
	}
	for _, action := range []string{"capacity.inspect", "risk.evaluate", "risk.list"} {
		q := InsightRequest{Collection: "over", Subject: target}
		if action != "capacity.inspect" {
			q.Rule = string(check.RuleSwitchScale)
		}
		page := domainQuery(t, path, action, q)
		if page.GapCount != 0 || page.Coverage != "complete" {
			t.Fatalf("unrelated dimensions changed coverage for %s: %+v", action, page.Gaps)
		}
	}
	other := domainQuery(t, path, "risk.compare", InsightRequest{Before: evaluationID("over", rules), After: evaluationID("restored", rules), Rule: string(check.RuleNVEPeerDown), Subject: target})
	if len(other.Findings) != 0 {
		t.Fatalf("comparison escaped the rule or subject filter: %+v", other.Findings)
	}
	for id, want := range map[string]string{"absent": "incomparable", "reused": "incomparable", "restored": "resolved"} {
		p := domainQuery(t, path, "risk.compare", InsightRequest{Before: evaluationID("over", rules), After: evaluationID(id, rules), Rule: string(check.RuleSwitchScale), Subject: target})
		if len(p.Findings) != 1 || p.Findings[0].Transition != want || id == "restored" && (len(p.Findings[0].EvidenceIDs) != 4 || p.GapCount != 0) {
			t.Fatalf("%s: %+v", id, p.Findings)
		}
	}
}

func TestMissingCapacityProofStopsReplay(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "actor", false)
	at := time.Now().UTC().Add(-time.Minute)
	root := t.TempDir()
	cfg := domainTable{device.DimConfig, "hostname DC1-LEF01\n"}
	path := domainPublish(t, root, "leaf", at, domainMember(t, 1, at, cfg))
	if _, err := ScanRisk(ctx, path, "lab", "leaf", true); err != nil {
		t.Fatal(err)
	}
	updateScanDB(t, path, "DELETE FROM private_evaluation_evidence WHERE dimension='cdp'")
	if err := environment.VerifyHistory(ctx, path, "lab"); err == nil {
		t.Fatal("deleted evidence passed verification")
	}
	if _, err := ScanRisk(ctx, path, "lab", "leaf", false); !errors.Is(err, errEvaluationMismatch) {
		t.Fatalf("scan reused corrupt evidence: %v", err)
	}
	q := InsightRequest{Environment: "lab", Collection: "leaf", Rule: string(check.RuleSwitchScale)}
	if _, err := ReadInsight(ctx, path, "risk.evaluate", q); !errors.Is(err, errEvaluationMismatch) {
		t.Fatalf("evaluation used corrupt evidence: %v", err)
	}
	if _, err := RebuildRisk(ctx, path, "lab", "leaf", true); !errors.Is(err, errEvaluationMismatch) {
		t.Fatalf("rebuild overwrote corrupt immutable proof: %v", err)
	}
}

func TestScaleDescriptorsFreezeEvidenceAndLimits(t *testing.T) {
	t.Parallel()
	limits := map[string]int{"vlans": 3967, "ports": 0, "port_channels": 511, "macs": 90000, "nve_peers": 256}
	for _, rule := range ArchivedRules() {
		if rule.ID != string(check.RuleSwitchScale) {
			continue
		}
		for _, r := range rule.Resources {
			limit, ok := limits[r.Name]
			if !ok || r.Limit != limit || r.ThresholdPercent != 80 || len(r.Dimensions) != 1+len(capacityDimensions(ObjectRef{Kind: "capacity", Name: r.Name})) || r.Dimensions[0] != string(device.DimConfig) {
				t.Fatalf("wrong scale descriptor %+v", r)
			}
			delete(limits, r.Name)
		}
	}
	if len(limits) != 0 {
		t.Fatalf("missing scale descriptors %v", limits)
	}
}

func TestPortUtilizationSeparatesReservations(t *testing.T) {
	t.Parallel()
	path := publishCapacity(t, 1)
	p := domainQuery(t, path, "capacity.inspect", InsightRequest{Collection: "up", Limit: 100})
	want := map[string]bool{"ports_up": true, "ports_reserved": true, "ports_idle": true, "ports_unknown": true}
	for _, f := range p.Facts {
		if f.Subject.Name == "ports" && want[f.Attribute] {
			if len(f.EvidenceIDs) != 5 {
				t.Fatalf("%s only %d sources", f.Attribute, len(f.EvidenceIDs))
			}
			delete(want, f.Attribute)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing port counters %v", want)
	}
}

func TestDiscoveryCapacityProofs(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	lldp := domainTable{device.DimLLDP, domainRead(t, "lldp.txt")}
	cdp := domainTable{device.DimCDP, domainRead(t, "cdp.txt")}
	for _, tc := range []struct {
		name   string
		tables []domainTable
	}{
		{"lldp", []domainTable{lldp}}, {"cdp", []domainTable{cdp}}, {"both", []domainTable{lldp, cdp}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tables := []domainTable{
				{device.DimConfig, "hostname DC1-LEF01\ninterface Ethernet1/3\ninterface nve1\n"},
				{device.DimInterfaces, domainRead(t, "interfaces.txt")},
				{device.DimMACs, domainRead(t, "macs.txt")},
				{device.DimPortChannels, domainRead(t, "port_channels.txt")},
				{device.DimNVEPeers, domainRead(t, "nve_peers.txt")},
			}
			path := domainPublish(t, t.TempDir(), "leaf", at, domainMember(t, 1, at, append(tables, tc.tables...)...))
			ctx := testCaller(t, "reader", true)
			if _, err := ScanRisk(ctx, path, "lab", "leaf", true); err != nil {
				t.Fatal(err)
			}
			p := domainQuery(t, path, "capacity.inspect", InsightRequest{Collection: "leaf", Limit: 100})
			found := false
			for _, f := range p.Facts {
				if f.Subject.Name == "ports" && f.Attribute == "ports_idle" {
					found = true
					if len(f.EvidenceIDs) != 4+len(tc.tables) {
						t.Fatalf("wrong sources %+v", f)
					}
				}
			}
			if !found || p.GapCount != 0 {
				t.Fatalf("idle=%v gaps=%+v", found, p.Gaps)
			}
			if tc.name == "both" {
				updateScanDB(t, path, "DELETE FROM private_evaluation_evidence WHERE dimension='lldp'")
				if err := environment.VerifyHistory(ctx, path, "lab"); err == nil {
					t.Fatal("lost LLDP proof accepted")
				}
			}
		})
	}
}
