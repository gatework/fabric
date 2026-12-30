package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/authz"

	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/review"
)

func boundPlan(t *testing.T, owner string) (env, *review.Bundle, string) {
	t.Helper()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	id := importNamedCaptureFixture(t, &e, snapshotWithMACs(t), map[string]string{
		"198.51.100.11": "DC1-LEF01", "198.51.100.12": "DC1-LEF02",
	})
	delete(e.environ, "GATEWORK_ENVIRONMENT")
	e.environmentName = "fixture"
	file := filepath.Join(e.home, ".gatework", "environments", "fixture.yml")
	if err := os.WriteFile(file, []byte("inventory: fixture-devices.yml\nexecution_owner: "+owner+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	plans := t.TempDir()
	code := run(t.Context(), []string{"change", "--plan", "--save-plan", "--snapshot", id, "--intent", "../../testdata/intent.yaml", "--plans", plans, "--environment", e.environmentName, "--switch", "DC1-LEF01,DC1-LEF02"}, e)
	if code != ExitOK {
		t.Fatalf("plan: %d %s %s", code, diag.String(), out.String())
	}
	dirs, err := os.ReadDir(filepath.Join(plans, "v2"))
	if err != nil || len(dirs) != 1 {
		t.Fatalf("plan dirs: %v %v", dirs, err)
	}
	b, err := reviewed(t.Context(), filepath.Join(plans, "v2"), dirs[0].Name())
	if err != nil || !b.Generation.Valid() || b.Environment != "fixture" || string(b.Snapshot) != id {
		t.Fatalf("missing binding: %+v %v", b, err)
	}
	return e, b, plans
}

func TestChangeRechecksBindingBeforeSend(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	e, b, _ := boundPlan(t, "cli")
	ds, err := e.reviewedDevices(ctx, b)
	if err != nil || len(ds) != 2 || b.ExecutionOwner != "cli" {
		t.Fatalf("reviewed %v: %v", ds, err)
	}
	var g guard
	if g.authorize(authz.PermDeploy)(ds[0]) == nil {
		t.Fatal("unbound authorization")
	}
	g.bind(ctx, ds)
	recheck := g.recheck(ctx, e, b, "", authz.PermDeploy)
	if err := recheck(ds[0]); err != nil {
		t.Fatal(err)
	}
	// A one-sided repair must recheck the peer even if its identity
	// has not changed since the first authorization.
	repair := *b
	item := *b.Items[0]
	item.Peer = &review.PeerBaseline{Device: ds[1], Hostname: ds[1].Name}
	repair.Items = []*review.Item{&item}
	policy := filepath.Join(t.TempDir(), "authz.yml")
	g.actor = "alice"
	recheckPlanned := g.recheck(ctx, e, b, policy, authz.PermDeploy)
	for _, permissions := range []string{"deploy, view", "deploy"} {
		body := "roles: [{name: ops, permissions: [" + permissions + "]}]\nbindings: {alice: [ops]}\n"
		if err := os.WriteFile(policy, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := recheckPlanned(ds[0]); (err == nil) != strings.Contains(permissions, "view") {
			t.Fatalf("planned peer policy %s: %v", permissions, err)
		}
		err := g.recheck(ctx, e, &repair, policy, authz.PermDeploy)(ds[0])
		if (err == nil) != strings.Contains(permissions, "view") {
			t.Fatalf("peer policy %s: %v", permissions, err)
		}
	}
	foreign := e
	foreign.environmentName = "other"
	if _, err := foreign.reviewedDevices(ctx, b); !errors.Is(err, errExecutionOwner) {
		t.Fatalf("foreign environment: %v", err)
	}
	other := *b
	other.Generation = ""
	if _, err := e.reviewedDevices(ctx, &other); !errors.Is(err, errExecutionOwner) {
		t.Fatalf("empty generation: %v", err)
	}
	dir := filepath.Join(e.home, ".gatework", "environments")
	inv := filepath.Join(dir, "fixture-devices.yml")
	src, err := os.ReadFile(inv)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ from, to string }{
		{"id: 198.51.100.12", "id: replacement"},
		{"name: DC1-LEF02", "name: foreign"},
		{"platform: cisco_nxos", "platform: other"},
		{"labels: {}", "labels: {view: other}"},
		{"mgmt: 198.51.100.12", "mgmt: 198.51.100.15"},
		{"name: DC1-LEF02", "name: DC1-LEF02\n      execution_owner: motor"},
	} {
		body := strings.Replace(string(src), tc.from, tc.to, 1)
		if body == string(src) {
			t.Fatalf("fixture does not contain %q: %s", tc.from, src)
		}
		if err := os.WriteFile(inv, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := recheck(ds[0]); err == nil || !strings.Contains(err.Error(), "重新规划") {
			t.Fatalf("%s failed to invalidate review: %v", tc.from, err)
		}
	}
	if err := os.WriteFile(inv, src, 0600); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"unknown", "motor", ""} {
		if err := os.WriteFile(filepath.Join(dir, "fixture.yml"), []byte("inventory: fixture-devices.yml\nexecution_owner: "+owner+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := recheck(ds[0]); err == nil {
			t.Fatalf("ownership changed to %q between waves", owner)
		}
	}
}

func TestMotorAndUnknownOwnersAllowPreviewOnly(t *testing.T) {
	t.Parallel()
	for _, owner := range []string{"motor", "unknown", ""} {
		e, b, plans := boundPlan(t, owner)
		if owner == "motor" && b.ExecutionOwner != "motor" || owner != "motor" && b.ExecutionOwner != "" {
			t.Fatalf("unexpected owner %s", b.ExecutionOwner)
		}
		dial, ds, err := (&changeOptions{applyID: b.ID}).changeDialer(t.Context(), e, b)
		if !errors.Is(err, errExecutionOwner) || dial != nil || len(ds) > 0 {
			t.Fatalf("opened change dialer for %q: %v", owner, err)
		}
		journal := t.TempDir()
		for _, flags := range [][]string{nil, {"--env-file", "override.env"}, {"--port", "1"}} {
			var out, diag bytes.Buffer
			e.stdout, e.stderr = &out, &diag
			args := []string{"change", "--apply", b.ID, "--confirm", b.ID, "--plans", plans, "--journal", journal, "--environment", "fixture", "--json"}
			if code := run(t.Context(), append(args, flags...), e); code == ExitOK || len(flags) == 0 && !strings.Contains(out.String(), "execution_owner") {
				t.Fatalf("apply %q flags=%v: %d %s %s", owner, flags, code, out.String(), diag.String())
			}
			dirs, err := os.ReadDir(journal)
			if err != nil || len(dirs) > 0 {
				t.Fatalf("started journal for %q: %v %v", owner, dirs, err)
			}
		}
	}
}

func TestPlanHandoffDistinguishesMissingAndMixedOwners(t *testing.T) {
	t.Parallel()
	f := &fleet.Fleet{Owners: map[string]string{"1": "cli", "2": "motor", "3": "motor"}}
	for _, tc := range []struct {
		addresses      []string
		owner, message string
	}{
		{[]string{"1"}, "cli", "--show plan --environment lab"},
		{[]string{"2", "3"}, "motor", "Motor"},
		{[]string{"1", "2", "3"}, "mixed", "拆分"},
		{[]string{"1", "2", "unknown"}, "", "未绑定"},
	} {
		b := &review.Bundle{ID: "plan", Environment: "lab", ExecutionOwner: f.OwnerFor(tc.addresses)}
		h := planHandoff(b)
		if h.Owner != tc.owner || !strings.Contains(h.Message, tc.message) || strings.Contains(h.Message, "--apply") {
			t.Errorf("addresses=%v handoff=%+v", tc.addresses, h)
		}
	}
}
