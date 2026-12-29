package bootstrap_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/fabric/internal/bootstrap"
)

func TestLoadConfig(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := "intent: fabric/intent.yaml\nbaseline: ~/b.yaml\nsnapshot: /snap\nbackup_snapshot: fabric/backups\n"
	if err := os.WriteFile(filepath.Join(dir, "fabric.yml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("invalid dotenv \x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := bootstrap.LoadSettings(t.Context(), map[string]string{"GATEWORK_ENVIRONMENT": "lab"}, home, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(home, ".local", "share", "gatework", "v2", "environments", "lab", "tools", "fabric")
	tests := []struct{ name, got, want string }{
		{"path", c.Path, filepath.Join(dir, "fabric.yml")},
		{"intent relative to the file", c.Intent, filepath.Join(dir, "fabric", "intent.yaml")},
		{"baseline from home", c.Baseline, filepath.Join(home, "b.yaml")},
		{"snapshot", c.Snapshot, "/snap"},
		{"backup snapshot", c.BackupSnapshot, "fabric/backups"},
		{"snapshots default", c.Snapshots, filepath.Join(data, "snapshots")},
		{"plans default", c.Plans, filepath.Join(data, "plans")},
		{"journal default", c.Journal, filepath.Join(data, "executions")},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, tt.got, tt.want)
		}
	}
	defaults, _ := c.Defaults()
	if got := defaults["environment"]; got != "lab" {
		t.Fatalf("environment default = %q", got)
	}

	override := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "netops.yml"), []byte("environment: blue\nenvironments:\n  blue: {inventory: devices.yml}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	selected, err := bootstrap.LoadSettings(t.Context(), map[string]string{"GATEWORK_DATA_HOME": override}, home, "", "", false)
	if err != nil || selected.Network != "blue" || selected.Plans != filepath.Join(override, "v2", "environments", "blue", "tools", "fabric", "plans") {
		t.Fatalf("suite environment paths = %s %s, %v", selected.Network, selected.Plans, err)
	}
	scoped, err := bootstrap.LoadSettings(t.Context(), map[string]string{"GATEWORK_ENVIRONMENT": "lab", "GATEWORK_DATA_HOME": override}, home, "", "branch", false)
	if err != nil || scoped.Plans != filepath.Join(override, "v2", "environments", "branch", "tools", "fabric", "plans") {
		t.Fatalf("explicit environment plan root: %q, %v", scoped.Plans, err)
	}

}

func TestLoadConfig_missing(t *testing.T) {
	t.Parallel()
	if _, err := bootstrap.LoadSettings(t.Context(), map[string]string{}, t.TempDir(), "", "", false); err != nil {
		t.Fatalf("missing discovered file: %v", err)
	}
	env := map[string]string{"FABRIC_CONFIG": filepath.Join(t.TempDir(), "none.yml")}
	if _, err := bootstrap.LoadSettings(t.Context(), env, t.TempDir(), "", "", false); err == nil {
		t.Fatal("missing explicit file accepted")
	}
}

func TestCustomPrivateRoots(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "fabric.yml")
	if err := os.WriteFile(path, []byte("intent: intent.yml\nsnapshots: captures\nplans: plans\njournal: ledger\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := bootstrap.LoadSettings(t.Context(), nil, root, path, "lab", false)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Intent != filepath.Join(root, "intent.yml") || cfg.Snapshots != filepath.Join(root, "captures", "v2") ||
		cfg.Plans != filepath.Join(root, "plans", "v2") || cfg.Journal != filepath.Join(root, "ledger", "v2") {
		t.Fatalf("private roots %+v", cfg)
	}
}

func TestEnvironmentCannotInheritForeignFiles(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	file := filepath.Join(home, "fabric.yml")
	if err := os.WriteFile(file, []byte("environment: site1\nintent: intent.yml\nplans: plans\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ flag, variable string }{{"site2", ""}, {"", "site2"}} {
		if _, err := bootstrap.LoadSettings(t.Context(), map[string]string{"GATEWORK_ENVIRONMENT": tc.variable}, home, file, tc.flag, false); err == nil {
			t.Fatal("accepted cross-environment settings")
		}
	}
	c, err := bootstrap.LoadOperatorSettings(t.Context(), map[string]string{"FABRIC_CONFIG": file}, home, "site2")
	if err != nil || c.Network != "site2" || c.Intent != "" || c.Path != "" {
		t.Fatalf("linked settings: %+v %v", c, err)
	}
}

func TestManagedConfig(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gatework.yml"), []byte("layout_version: 4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"GATEWORK_HOME": root, "GATEWORK_ENVIRONMENT": "lab"}
	dir := filepath.Join(root, "environments", "lab")
	conf := filepath.Join(dir, "config")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "environment.yml"), []byte("inventory: inventory.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(conf, "fabric.yml")
	if err := os.WriteFile(file, []byte("intent: fabric/intent.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := bootstrap.LoadSettings(t.Context(), env, "", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "data", "changes", "fabric")
	if cfg.Journal != want || cfg.Plans != filepath.Join(want, "plans") || cfg.Snapshots != filepath.Join(dir, "data", "collections", "fabric", "batches") || cfg.Intent != filepath.Join(conf, "fabric", "intent.yml") {
		t.Fatalf("paths %+v", cfg)
	}
	if _, err := os.Stat(filepath.Join(dir, "data")); !os.IsNotExist(err) {
		t.Errorf("load initialized stores: %v", err)
	}
	for _, body := range []string{"journal: old", "plans: old", "snapshots: old", "environment: other", "intent: ../../other.yml", "known_hosts: ../old", "known_hosts: ."} {
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := bootstrap.LoadSettings(t.Context(), env, "", "", "", false); err == nil {
			t.Errorf("accepted: %q", body)
		}
	}
}

func TestManagedOperatorDefaultNeedsNoInventoryForSettings(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	cfg, err := bootstrap.LoadOperatorSettings(t.Context(), map[string]string{"GATEWORK_HOME": root}, "", "default")
	if err != nil || cfg.Plans != filepath.Join(root, "environments", "default", "data", "changes", "fabric", "plans") {
		t.Fatalf("unconfigured service: %+v %v", cfg, err)
	}
}
