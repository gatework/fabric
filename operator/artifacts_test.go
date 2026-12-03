package operator

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStagePreservesEvidenceTimeAndConfinesInput(t *testing.T) {
	t.Parallel()
	root, work := t.TempDir(), t.TempDir()
	dir := filepath.Join(root, "backups")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "leaf.cfg")
	if err := os.WriteFile(file, []byte("hostname leaf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2025, 9, 10, 11, 12, 13, 0, time.UTC)
	if err := os.Chtimes(file, at, at); err != nil {
		t.Fatal(err)
	}
	call := invocation{ctx: t.Context(), work: work, artifactRoot: root, refs: map[string]string{}}
	local, err := call.stage("backups", true)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(local, "leaf.cfg"))
	if err != nil || !st.ModTime().Equal(at) {
		t.Fatalf("staged evidence timestamp %v, %v", st, err)
	}
	if err := os.Symlink(filepath.Join(work, "private"), filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"../backups", "/backups", "backups"} {
		if _, err := call.stage(ref, true); !errors.Is(err, errArtifact) {
			t.Errorf("stage(%q) = %v", ref, err)
		}
	}
}
