package deploy_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/netops/v2/evidence"
)

func TestRepairProvisionChecksBothRevisionsAndStagedPlan(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	original := []byte(read(t, "../../testdata/intent.yaml"))
	file, plans := filepath.Join(t.TempDir(), "intent.yaml"), t.TempDir()
	put := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(file, string(original))
	in, err := fabric.DecodeIntent(original)
	if err != nil {
		t.Fatal(err)
	}
	b := bundle(t)
	r, err := review.SaveProvision(ctx, file, plans, original, in, b)
	if err != nil || !r.Saved || !r.Committed || r.Phase != "saved" || r.PlanID != b.ID || r.Revision != string(evidence.DigestOf(original)) || r.IntentDigest != string(b.Intent) {
		t.Fatalf("receipt %+v err %v", r, err)
	}
	// Reconstruct the state after intent sync but before manifest publication.
	final, pending := filepath.Join(r.Path, "manifest.json"), filepath.Join(r.Path, ".pending-manifest.json")
	if err := os.Rename(final, pending); err != nil {
		t.Fatal(err)
	}
	if _, err := review.ReadBundle(ctx, r.Path); err == nil {
		t.Fatal("staged plan visible")
	}
	originalNew := read(t, file)
	for _, path := range []string{file, file + ".bak"} {
		body := read(t, path)
		put(path, body+"# changed\n")
		if _, err := review.RepairProvision(ctx, file, plans, "fixture", r); !errors.Is(err, review.ErrIntentChanged) {
			t.Fatal(path, err)
		}
		put(path, body)
	}
	if _, err := review.RepairProvision(ctx, file, plans, "other", r); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("cross-environment recovery: %v", err)
	}
	script := filepath.Join(r.Path, "scripts", b.Items[0].Member.Name+".cfg")
	body := read(t, script)
	put(script, "unexpected")
	if _, err := review.RepairProvision(ctx, file, plans, "fixture", r); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("staged script: %v", err)
	}
	put(script, body)
	if _, err := os.Stat(final); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed repair published plan")
	}
	for range 2 {
		got, err := review.RepairProvision(ctx, file, plans, "fixture", r)
		if err != nil || got != r {
			t.Fatalf("idempotent repair %+v, err %v", got, err)
		}
		if restored, err := review.ReadBundle(ctx, r.Path); err != nil || restored.ID != b.ID {
			t.Fatal(err)
		}
		if read(t, file) != originalNew || read(t, file+".bak") != string(original) {
			t.Fatal("repair rewrote an intent")
		}
	}
}
