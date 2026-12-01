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
	c, err := bootstrap.LoadSettings(t.Context(), map[string]string{"GATEWORK_ENVIRONMENT": "lab"}, home, "", false)
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(home, ".local", "share", "gatework", "fabric")
	tests := []struct{ name, got, want string }{
		{"path", c.Path, filepath.Join(dir, "fabric.yml")},
		{"intent relative to the file", c.Intent, filepath.Join(dir, "fabric", "intent.yaml")},
		{"baseline from home", c.Baseline, filepath.Join(home, "b.yaml")},
		{"snapshot", c.Snapshot, "/snap"},
		{"backup snapshot", c.BackupSnapshot, filepath.Join(dir, "fabric", "backups")},
		{"snapshots default", c.Snapshots, filepath.Join(data, "snapshots")},
		{"plans default", c.Plans, filepath.Join(data, "plans")},
		{"journal default", c.Journal, filepath.Join(data, "executions")},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, tt.got, tt.want)
		}
	}
	_, defaults := c.Defaults()
	if got := defaults["fabric collect"]["environment"]; got != "lab" {
		t.Fatalf("collect environment = %q", got)
	}

}

func TestLoadConfig_missing(t *testing.T) {
	t.Parallel()
	if _, err := bootstrap.LoadSettings(t.Context(), map[string]string{}, t.TempDir(), "", false); err != nil {
		t.Fatalf("missing discovered file: %v", err)
	}
	env := map[string]string{"FABRIC_CONFIG": filepath.Join(t.TempDir(), "none.yml")}
	if _, err := bootstrap.LoadSettings(t.Context(), env, t.TempDir(), "", false); err == nil {
		t.Fatal("missing explicit file accepted")
	}
}
