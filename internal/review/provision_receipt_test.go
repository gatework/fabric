package review

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/evidence"
)

func TestPostCommitReceiptSurvivesPublicationFailure(t *testing.T) {
	t.Parallel()
	r := ProvisionReceipt{Path: t.TempDir(), Committed: true, PlanID: "plan", Revision: "rev", IntentDigest: "new"}
	for _, tc := range []struct {
		pending bool
		phase   string
	}{{true, "manifest_publish"}, {false, "manifest_sync"}} {
		if !tc.pending {
			r.Path = filepath.Join(t.TempDir(), "missing")
		}
		got, err := publishProvision(t.Context(), r, tc.pending)
		if !errors.Is(err, os.ErrNotExist) || !got.Committed || got.Saved || got.Phase != tc.phase || got.PlanID != r.PlanID || got.Revision != r.Revision || got.IntentDigest != r.IntentDigest {
			t.Fatalf("post-commit receipt %+v, err %v", got, err)
		}
	}
}

// Simulate a process interruption immediately after the intent rename but
// before the prepared receipt is marked durable.
func TestRestorePreparedSave(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "intent.yaml")
	original, current := []byte("original"), []byte("saved")
	k, err := NewSaveKey("lab", "caller", "retry", "requested")
	if err != nil {
		t.Fatal(err)
	}
	r := ProvisionReceipt{Revision: string(evidence.DigestOf(original)), IntentDigest: string(evidence.DigestOf(current)), RequestID: string(k.ID), Phase: "prepared"}
	k.PreviewDigest = string(evidence.DigestOf([]byte("reviewed")))
	r.PreviewDigest, r.Confirmed = k.PreviewDigest, true
	if err := k.persist(ctx, path, r); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, current, 0600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := SavedProvision(ctx, path, "", k); !found || !errors.Is(err, ErrIntentChanged) {
		t.Fatalf("missing backup accepted: %v", err)
	}
	if err := os.WriteFile(path+".bak", original, 0600); err != nil {
		t.Fatal(err)
	}
	got, found, err := SavedProvision(ctx, path, "", k)
	if !found || !errors.Is(err, ErrSavePending) || !got.Committed || got.Saved {
		t.Fatalf("interrupted commit: %+v %v", got, err)
	}
	got.PreviewDigest, got.Confirmed = "", false
	got, err = RepairProvision(ctx, path, "", "lab", got)
	if err != nil || !got.Saved || !got.Confirmed || got.PreviewDigest != k.PreviewDigest {
		t.Fatal(got, err)
	}
	if err := RecordPublication(ctx, path, got); err != nil {
		t.Fatal(err)
	}
	replay, found, err := SavedProvision(ctx, path, "", k)
	if !found || err != nil || replay != got {
		t.Fatal(replay, err)
	}
}
