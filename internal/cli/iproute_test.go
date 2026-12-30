package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
)

func TestIPv4RouteCommandContract(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	e.home = t.TempDir()
	base := t.TempDir()
	e.environ = map[string]string{"GATEWORK_DATA_HOME": base}
	dir := filepath.Join(e.home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.yml"), []byte("inventory: devices.yml\nruntime_ttl: 2h\n"), 0600); err != nil {
		t.Fatal(err)
	}
	devices := "devices:\n  - {id: first, name: leaf, mgmt: 192.0.2.1, platform: cisco_nxos, site: dc1}\n  - {id: second, name: twin, mgmt: 192.0.2.2, platform: cisco_nxos, site: dc2}\n"
	if err := os.WriteFile(filepath.Join(dir, "devices.yml"), []byte(devices), 0600); err != nil {
		t.Fatal(err)
	}
	const ip = "198.51.100.8"
	query := []string{"route", ip, "--switch", "leaf", "--vrf", "blue", "--fabric", "dc1", "--environment", "lab"}
	runCmd := func(want int, args ...string) {
		t.Helper()
		out.Reset()
		diag.Reset()
		if code := run(ctx, args, e); code != want {
			t.Fatalf("%v exit %d want %d: %s %s", args, code, want, &out, &diag)
		}
	}
	runCmd(ExitIncomplete, query...)
	if !strings.Contains(out.String(), "fabric collect route "+ip) || !strings.Contains(out.String(), "--dry-run") {
		t.Fatal(out.String())
	}
	runCmd(ExitOK, append([]string{"collect"}, append(query, "--dry-run", "--json")...)...)
	var preview struct {
		Operation string
		Result    struct {
			Targets  []device.Device
			Commands []string
		}
	}
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil || preview.Operation != "fabric.collect.route.preview" || len(preview.Result.Targets) != 1 || preview.Result.Targets[0].ID != "first" || len(preview.Result.Commands) != 2 {
		t.Fatalf("preview: %s %v", &out, err)
	}
	for _, args := range [][]string{
		{"collect", "route", ip, "--environment", "lab", "--switch", "leaf", "--dry-run"},
		{"collect", "route", ip, "--environment", "lab", "--switch", "leaf", "--vrf", "all", "--dry-run"},
		{"collect", "route", ip, "--environment", "lab", "--switch", "leaf", "--fabric", "dc2", "--vrf", "blue", "--dry-run"},
		append(query, "--collection", ""),
		append(query, "--region", "dc2"),
		{"route", "2001:db8::1", "--environment", "lab"},
	} {
		runCmd(ExitError, args...)
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
		t.Fatalf("preview/read touched data: %v %v", entries, err)
	}
	q := app.RouteQuery{Environment: "lab", IP: ip, VRF: "blue"}
	d := device.Device{ID: "first", Name: "leaf", Platform: nxos.Platform, Site: "dc1", Mgmt: netip.MustParseAddr("192.0.2.1")}
	at := time.Now().UTC().Add(-time.Minute)
	cmd, err := nxos.IPRouteCommand(ip, q.VRF)
	if err != nil {
		t.Fatal(err)
	}
	raw := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: nxos.RunningConfig, Identity: cache.IdentityMatched, CollectionID: "unit", RecordedAt: at, Raw: "hostname leaf"},
		{Command: cmd, Identity: cache.IdentityMatched, CollectionID: "unit", RecordedAt: at.Add(time.Second), Raw: "IP Route Table for VRF \"blue\"\n0.0.0.0/0, ubest/mbest: 1/0\n *via 192.0.2.253, Ethernet1/1, [1/0], 1d, static"},
	}}
	r, err := app.PublishRoute(ctx, nboot.VersionedDir(base), q, d, raw, at, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runCmd(ExitOK, append(query, "--detail")...)
	if !strings.Contains(out.String(), "默认路由") || !strings.Contains(out.String(), "192.0.2.253") || !strings.Contains(out.String(), r.Collection) {
		t.Fatal(out.String())
	}
	runCmd(ExitOK, append(query, "--collection", r.Collection, "--json")...)
	if !strings.Contains(out.String(), `"fabric.route"`) || !strings.Contains(out.String(), `"0.0.0.0/0"`) {
		t.Fatal(out.String())
	}
	runCmd(ExitIncomplete, "route", ip, "--environment", "lab", "--fabric", "dc2")
	runCmd(ExitIncomplete, "route", "198.51.100.9", "--environment", "lab", "--collection", r.Collection)

	// Stale negative evidence must not make automation report a current fault.
	for i := range raw.Outputs {
		raw.Outputs[i].RecordedAt = raw.Outputs[i].RecordedAt.Add(-4 * time.Hour)
	}
	raw.Outputs[1].Raw = "IP Route Table for VRF \"blue\"\nRoute not found"
	old, err := app.PublishRoute(ctx, nboot.VersionedDir(base), q, d, raw, raw.Outputs[0].RecordedAt, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runCmd(ExitIncomplete, append(query, "--collection", old.Collection, "--json")...)
	var page struct {
		Result struct {
			Incomplete, Findings bool
			Routes               []app.RouteResult
		}
	}
	if err := json.Unmarshal(out.Bytes(), &page); err != nil || !page.Result.Incomplete || page.Result.Findings || len(page.Result.Routes) != 1 || !page.Result.Routes[0].Stale || page.Result.Routes[0].Status != "not_found" {
		t.Fatalf("stale route verdict: %v %s", err, &out)
	}
}

func TestCollectRouteUsesLogicalAreaWithoutMutatingSite(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	e.home = t.TempDir()
	e.environ = map[string]string{}
	dir := filepath.Join(e.home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(testIntent)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"lab.yml":     "inventory: devices.yml\n",
		"devices.yml": "devices:\n - {id: first, name: DC1-LEF01, platform: cisco_nxos, mgmt: 198.51.100.11, site: campus}\n - {id: second, name: DC1-LEF01, platform: cisco_nxos, mgmt: 192.0.2.2, site: campus}\n",
		"intent.yml":  string(src), "settings.yml": "intent: intent.yml\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"collect", "route", "198.51.100.30", "--switch", "DC1-LEF01", "--vrf", "PROD", "--settings", filepath.Join(dir, "settings.yml"), "--environment", "lab", "--dry-run", "--json", "--fabric", "dc1"}
	code := run(t.Context(), args, e)
	var doc struct {
		Result struct {
			Targets []device.Device
			Region  string
		}
	}
	if code != ExitOK || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Result.Targets) != 1 || doc.Result.Targets[0].Site != "campus" || doc.Result.Region != "dc1" {
		t.Fatalf("dry run %d: %s %s", code, &out, &diag)
	}
	out.Reset()
	diag.Reset()
	args[len(args)-1] = "campus"
	if run(t.Context(), args, e) == ExitOK {
		t.Fatal("accepted physical site as logical area")
	}
}
