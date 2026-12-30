package cli

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/store/environment"
)

func TestApplyRequiresExplicitFullDigest(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("a", 64)
	root := t.TempDir()
	ledger := filepath.Join(root, "executions")
	for _, tc := range []struct{ plan, confirm string }{
		{id, ""}, {id, id[:12]}, {id, strings.Repeat("b", 64)}, {id, strings.ToUpper(id)}, {id[:12], id[:12]}, {filepath.Join(root, id), id},
	} {
		var out, diag bytes.Buffer
		e := testEnv(&out, &diag)
		input := strings.NewReader(id + "\n")
		e.stdin = input
		args := []string{"change", "--apply", tc.plan, "--plans", root, "--journal", ledger}
		if tc.confirm != "" {
			args = append(args, "--confirm", tc.confirm)
		}
		if code := run(t.Context(), args, e); code != ExitError || !strings.Contains(diag.String(), "--confirm") || input.Len() != len(id)+1 {
			t.Errorf("%v: code %d, stderr %q, remaining input %d", args, code, diag.String(), input.Len())
		}
	}
	if _, err := os.Stat(ledger); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("execution store after rejected confirmations: %v", err)
	}
}

func TestChangeModesRejectConflictsBeforeIO(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("b", 64)
	missing := filepath.Join(t.TempDir(), "absent")
	for _, args := range [][]string{
		{"--show", id, "--apply", id, "--confirm", id},
		{"--plan", "--apply", id, "--confirm", id},
		{"--plan", "--save"},
		{"--plan", "--save=false"},
		{"--plan", "--live"},
		{"--show", id, "--save-plan"},
		{"--show", id, "--save-startup"},
		{"--plan", "--rollback-from", id[:32], "--switch", "192.0.2.1", "--save-plan"},
		{"--plan", "--rollback-from", id[:32], "--switch", "192.0.2.1", "--live"},
		{"--verify", "attempt", "--emergency"},
		{"--apply", id, "--confirm", id, "--prune"},
		{"--show", id, "--snapshot", id},
		{"--show", "bad-id"},
		{"--verify", strings.Repeat("A", 32)},
		{"--apply", id, "--confirm", id, "--lease-ttl", "0s"},
		{"--apply", id, "--confirm", id, "--rollback-from", "attempt"},
		{"--plan", "--rollback-from", "attempt"},
		{"--plan", "--rollback-from", "attempt", "--switch", "192.0.2.1"},
		{"--rollback-from", "attempt", "--switch", "192.0.2.1"},
		{"apply", id, "--confirm", id},
	} {
		var out, diag bytes.Buffer
		e := testEnv(&out, &diag)
		args = append([]string{"change", "--no-settings", "--plans", missing, "--journal", missing}, args...)
		if code := run(t.Context(), args, e); code != ExitError || out.Len() != 0 {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out.String(), diag.String())
		}
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid arguments created execution state: %v", err)
	}
}

func TestChangeHelpListsAllModes(t *testing.T) {
	t.Parallel()
	code, out, diag := runCLI(t, "change", "--help")
	if code != ExitOK || diag != "" {
		t.Fatalf("change help: %d, %s", code, diag)
	}
	for _, flag := range []string{"--plan", "--show", "--apply", "--verify", "--rollback-from", "--confirm", "--save-plan", "--save-startup", "--live"} {
		if !strings.Contains(out, flag) {
			t.Errorf("missing %s", flag)
		}
	}
}

func TestPlanIndexesSelectedEnvironment(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	data := t.TempDir()
	e.environ = map[string]string{"GATEWORK_DATA_HOME": data}
	ref := importCaptureFixture(t, &e, snapshotWithMACs(t))
	delete(e.environ, "GATEWORK_ENVIRONMENT")
	plans := t.TempDir()
	args := []string{"change", "--environment", "fixture", "--plan", "--snapshot", ref, "--intent", "../../testdata/intent.yaml", "--switch", "DC1-LEF01,DC1-LEF02", "--plans", plans}
	if code := run(t.Context(), append(args, "--json"), e); code != ExitOK || !strings.Contains(out.String(), "fabric.change.plan_preview") || !strings.Contains(strings.ReplaceAll(out.String(), " ", ""), `"saved":false`) {
		t.Fatalf("preview exit %d: %s %s", code, diag.String(), out.String())
	}
	out.Reset()
	if code := run(t.Context(), append(args, "--json", "--save-startup"), e); code != ExitOK || !strings.Contains(strings.ReplaceAll(out.String(), " ", ""), `"save":true`) || !strings.Contains(strings.ReplaceAll(out.String(), " ", ""), `"saved":false`) {
		t.Fatalf("startup preview exit %d: %s %s", code, diag.String(), out.String())
	}
	if entries, err := os.ReadDir(plans); err != nil || len(entries) != 0 {
		t.Fatalf("preview wrote plans: %v %v", entries, err)
	}
	out.Reset()
	args = append(args, "--save-plan")
	if code := run(t.Context(), args, e); code != ExitOK || strings.Contains(out.String(), "--apply") {
		t.Fatalf("plan exit %d: %s", code, diag.String())
	}
	entries, err := os.ReadDir(filepath.Join(plans, "v2"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("issued plans: %v %v", entries, err)
	}
	b, err := reviewed(t.Context(), filepath.Join(plans, "v2"), entries[0].Name())
	if err != nil || b.Save {
		t.Fatalf("local plan save changed startup policy: %v", err)
	}
	var module string
	path, err := environment.Path(filepath.Join(data, "v2"), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := environment.Read(t.Context(), path, func(db *sql.DB) error {
		return db.QueryRowContext(t.Context(), "SELECT module FROM v1_plans WHERE plan_id=?", entries[0].Name()).Scan(&module)
	}); err != nil || module != "fabric" {
		t.Fatalf("owner index: %s %v", module, err)
	}
	if _, err := os.Stat(filepath.Join(data, "v2", "default.sqlite")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected default environment: %v", err)
	}
}
