package operator

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/store/artifact"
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
	files := artifact.New(root, "fabric", artifact.Options{PreserveTimes: true})
	defer files.Close()
	local, err := files.StageIsolated(t.Context(), "backups", artifact.DirectoryOnly)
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
		if _, err := files.StageIsolated(t.Context(), ref, artifact.DirectoryOnly); err == nil {
			t.Errorf("stage(%q) = %v", ref, err)
		}
	}
}
