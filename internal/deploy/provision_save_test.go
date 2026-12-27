package deploy_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/review"
)

func TestIntentWritersCompareOriginalUnderOneLock(t *testing.T) {
	t.Parallel()
	original := []byte(read(t, "../../testdata/intent.yaml"))
	file := filepath.Join(t.TempDir(), "intent.yaml")
	if err := os.WriteFile(file, original, 0o600); err != nil {
		t.Fatal(err)
	}
	plans := t.TempDir()
	type result struct {
		id   string
		want []byte
		path string
		err  error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for _, action := range []string{"old", "assign"} {
		f := fleet(t)
		in := f.Intent
		in.Regions[0].Name = action
		b, err := review.Plan(review.PlanRequest{Fleet: f, Switches: leafNames()})
		if err != nil || len(b.Items) == 0 {
			t.Fatalf("create plan: %v", err)
		}
		want, err := fabric.EncodeIntent(in)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			<-start
			var receipt review.ProvisionReceipt
			var err error
			if action == "assign" {
				receipt, err = review.SaveAssignment(t.Context(), file, plans, original, &review.Provisioned{Intent: in, Bundle: b})
			} else {
				receipt, err = review.SaveProvision(t.Context(), file, plans, original, in, b)
			}
			results <- result{b.ID, want, receipt.Path, err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	if first.err != nil || !errors.Is(second.err, review.ErrIntentChanged) {
		t.Fatalf("commits: %v / %v", first.err, second.err)
	}
	if got := []byte(read(t, file)); !bytes.Equal(got, first.want) || read(t, file+".bak") != string(original) {
		t.Fatalf("intent or its backup lost a revision")
	}
	batches, err := os.ReadDir(plans)
	if err != nil || len(batches) != 1 {
		t.Fatalf("expected one published batch: %v %v", batches, err)
	}
	if filepath.Base(first.path) != first.id {
		t.Fatal("published plan directory must match its identifier")
	}
	if _, err := review.ReadBundle(t.Context(), first.path); err != nil {
		t.Fatalf("published plan unreadable: %v", err)
	}
}

func TestIntentBackupFailureDiscardsStagedBundle(t *testing.T) {
	t.Parallel()
	original := []byte(read(t, "../../testdata/intent.yaml"))
	file := filepath.Join(t.TempDir(), "intent.yaml")
	if err := os.WriteFile(file, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file+".bak", 0o700); err != nil {
		t.Fatal(err)
	}
	plans := t.TempDir()
	in, err := fabric.DecodeIntent(original)
	if err != nil {
		t.Fatal(err)
	}
	b := bundle(t)
	originalName := in.Regions[0].Name
	in.Regions[0].Name = "new"
	if _, err := review.SaveProvision(t.Context(), file, plans, original, in, b); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("saving a plan for a different intent: %v", err)
	}
	in.Regions[0].Name = originalName
	_, err = review.SaveProvision(t.Context(), file, plans, original, in, b)
	if err == nil || !strings.Contains(err.Error(), "backup intent") {
		t.Fatalf("expected backup failure: %v", err)
	}
	entries, err := os.ReadDir(plans)
	if err != nil || len(entries) != 0 || read(t, file) != string(original) {
		t.Fatalf("failed save left a plan or changed intent: %v %v", entries, err)
	}
}
