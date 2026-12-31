package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
)

func TestPatrolRollingGatewayWithoutPerAttributeResult(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	l := bootstrap.Env{App: "netops", Environ: map[string]string{"GATEWORK_HOME": root, "GATEWORK_ENVIRONMENT": "lab"}}
	ctx := testCaller(t, "on-call", false)
	paths := l.Paths("lab")
	for _, dir := range []string{paths.Jobs(), paths.Config()} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for path, content := range map[string]string{filepath.Join(root, "gatework.yml"): "layout_version: 4\n", filepath.Join(paths.Config(), "environment.yml"): "{}\n"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	body, err := os.ReadFile("../../testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	registerActive(t, paths.Database(), "intent", "i1", string(body))
	refs, err := References(ctx, paths.Database(), "lab", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := domainRead(t, "leaf.cfg")
	for n, id := range []string{"r1", "r2", "f1", "f2"} {
		at := now.Add(time.Duration(n-5) * time.Minute)
		job := "fabric.running_config"
		tables := []domainTable{{device.DimConfig, cfg}}
		if n < 2 {
			job = "fabric.runtime"
			tables[0].body = strings.ReplaceAll(cfg, "10.10.100.1/24", "10.10.100.2/24")
			tables = append(tables,
				domainTable{device.DimNVEPeers, domainRead(t, "nve_peers.txt")},
				domainTable{device.DimNVEVNIs, domainRead(t, "nve_vni.txt")},
				domainTable{device.DimBGP, domainRead(t, "bgp.txt")},
				domainTable{device.DimOSPF, domainRead(t, "ospf.txt")},
				domainTable{device.DimVPC, domainRead(t, "vpc.txt")},
				domainTable{device.DimInterfaces, domainRead(t, "interfaces.txt")},
				domainTable{device.DimPortChannels, domainRead(t, "port_channels.txt")},
				domainTable{device.DimMACs, domainRead(t, "macs.txt")},
				domainTable{device.DimL2Routes, domainRead(t, "l2routes.txt")},
				domainTable{device.DimMACIPs, domainRead(t, "macip_new.txt")},
				domainTable{device.DimCDP, domainRead(t, "cdp.txt")})
		}
		m := domainMember(t, 1, at, tables...)
		BindReferences(&m, refs)
		if err := environment.Publish(ctx, paths.Database(), "lab", environment.Collection{Module: "fabric", ID: id, Started: at, Finished: at, Devices: []environment.Member{m}}); err != nil {
			t.Fatal(err)
		}
		r := patrol.Round{At: at, Finished: at, Scope: "fleet", Environment: "lab", Job: job, State: "completed", Collection: id}
		if err := r.Confirm(ctx, paths.Database()); err != nil || r.State != "completed" {
			t.Fatal(r.State, err)
		}
		if err := patrol.Record(ctx, paths.Jobs(), r); err != nil {
			t.Fatal(err)
		}
	}
	ops := patrol.BindWithReview(nil, "fabric", Patrol, "lab")
	result, err := ops[0].Invoke(ctx, map[string]any{"rule": "fabric.gateway.addresses"})
	if err != nil {
		t.Fatal(err)
	}
	a := result["next_actions"].([]map[string]any)
	if len(a) != 2 {
		t.Fatalf("unexpected actions length=%d %v", len(a), result)
	}
	control := map[string]any{"rule": "fabric.gateway.addresses", "region": "dc1", "before": "r2", "after": "f2", "subject_key": a[0]["arguments"].(map[string]any)["subject_key"]}
	doc, err := ops[1].Invoke(ctx, control)
	if err != nil {
		t.Fatal(err)
	}
	p := doc["result"].(patrol.ReviewPage)
	if len(p.Items) != 1 || p.Items[0].Configuration.Status != "pass" || p.Items[0].Change != "resolved" {
		t.Fatal("control", p)
	}

	for n, action := range a {
		args := action["arguments"].(map[string]any)
		doc, err := ops[1].Invoke(ctx, args)
		if err != nil {
			t.Fatal(err)
		}
		p := doc["result"].(patrol.ReviewPage)
		if p.Matched != 1 || len(p.Items) != 1 {
			t.Fatal("lost historical observation", p)
		}
		row := p.Items[0]
		if row.After != "r2" || row.Historical != "fail" || row.Service.Status != "not_verified" {
			t.Fatal("changed historical result", row)
		}
		if n == 0 && (p.CurrentFailures != 1 || row.Configuration.Status != "fail") {
			t.Fatal("pinned pair no longer reproduces failure", row)
		}
		if n == 1 && (p.CurrentFailures != 0 || row.Configuration.Status != "not_verified" || !slices.Contains(row.Configuration.Gaps, "newer_round_unmatched")) {
			t.Fatal("absence in a newer cadence is neither a continuing failure nor a recovery", row)
		}
	}
}
