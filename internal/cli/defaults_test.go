package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/gatework/fabric/internal/bootstrap"
)

func TestApplyDefaults(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	root := newRoot(env{stdin: strings.NewReader(""), stdout: &out, stderr: &out, lookup: func(string) (string, bool) { return "", false }})
	cfg := bootstrap.Config{Workers: 16, Intent: "/i.yaml", Snapshot: "/snap", BackupSnapshot: "/backups", Plans: "/plans", Journal: "/journal", CollectionDir: "/snaps"}
	applyDefaults(root, cfg)
	tests := []struct{ cmd, flag, want string }{
		{"check", "intent", "/i.yaml"},
		{"check", "snapshot", "/snap"},
		{"check", "collection-dir", "/snaps"},
		{"check", "parallel", "16"},
		{"health", "snapshot", "/snap"},
		{"health", "collection-dir", "/snaps"},
		{"health", "parallel", "16"},
		{"deploy plan", "output", "/plans"},
		{"deploy apply", "journal", "/journal"},
		{"collect", "collection-dir", "/snaps"},
		{"collect", "parallel", "16"},
		{"adopt", "output", "-"},
	}
	for _, tt := range tests {
		c, _, err := root.Find(strings.Fields(tt.cmd))
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Flags().Lookup(tt.flag).Value.String(); got != tt.want {
			t.Errorf("%s --%s = %q, want %q", tt.cmd, tt.flag, got, tt.want)
		}
	}
}

func TestRetiredBackupDoesNotReadSettings(t *testing.T) {
	var out, errb bytes.Buffer
	e := testEnv(&out, &errb)
	e.environ = map[string]string{"FABRIC_CONFIG": "/missing"}
	if code := run(t.Context(), []string{"backup", "--json"}, e); code != ExitError || !strings.Contains(errb.String(), "fabric check --snapshot") {
		t.Fatalf("code %d: %s", code, errb.String())
	}
}
