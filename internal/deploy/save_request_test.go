package deploy_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/review"
)

func TestSaveResponseReplay(t *testing.T) {
	t.Parallel()
	original := []byte(read(t, "../../testdata/intent.yaml"))
	plans := t.TempDir()
	path := filepath.Join(t.TempDir(), "intent.yaml")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	in, err := fabric.DecodeIntent(original)
	if err != nil {
		t.Fatal(err)
	}
	b := bundle(t)
	first, err := review.SaveProvision(t.Context(), path, plans, original, in, b)
	if err != nil || first.RequestID == "" || !first.Committed {
		t.Fatal(first, err)
	}
	again, err := review.SaveProvision(t.Context(), path, plans, original, in, b)
	if err != nil || again != first {
		t.Fatalf("lost response replay: %v %v", again, err)
	}
	if read(t, path+".bak") != string(original) {
		t.Fatal("backup overwritten")
	}
}

func TestRejectChangedSubmission(t *testing.T) {
	t.Parallel()
	original := []byte(read(t, "../../testdata/intent.yaml"))
	path := filepath.Join(t.TempDir(), "intent.yaml")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	in, err := fabric.DecodeIntent(original)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := review.NewSaveKey("lab", "actor", "save-1", "in")
	if _, err := review.SaveProvisionFor(t.Context(), k, path, "", original, in, nil); err != nil {
		t.Fatal(err)
	}
	other, _ := review.NewSaveKey("lab", "actor", "save-1", "other")
	if _, _, err := review.SavedProvision(t.Context(), path, "", other); !errors.Is(err, review.ErrSaveConflict) {
		t.Fatal(err)
	}
	another, _ := review.NewSaveKey("lab", "other", "save-1", "in")
	if _, ok, err := review.SavedProvision(t.Context(), path, "", another); err != nil || ok {
		t.Fatal(ok, err)
	}
}
