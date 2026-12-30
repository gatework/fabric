package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/fabric/internal/deploy"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/internal/rollout"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
)

func TestVerificationPreservesEachVerdictWithoutResponses(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	now := time.Now().UTC()
	attempt := "original"
	before := []byte("original receipt")
	st, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(t.Context(), deploy.ReportPath(root, attempt), before); err != nil {
		t.Fatal(err)
	}
	for i, status := range []string{"unconfirmed", "verified"} {
		row := deploy.Verification{Switch: "leaf", Status: status, Detail: "private diagnostic"}
		id, err := saveVerification(t.Context(), root, attempt, "plan", []deploy.Verification{row}, now.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(filepath.Join(root, store.AttemptDir(root, "fabric", attempt, "fabric"), "verifications", id+".json"))
		if err != nil || evidence.DigestOf(body) != evidence.Digest(id) || bytes.Contains(body, []byte("private diagnostic")) || !bytes.Contains(body, []byte(status)) {
			t.Fatalf("independent verdict %v", err)
		}
	}
	body, err := st.Read(t.Context(), deploy.ReportPath(root, attempt), 0)
	if err != nil || !bytes.Equal(body, before) {
		t.Fatal("original receipt changed")
	}
}

func TestReadVerificationHistoryBindsAttemptPlanAndSwitch(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	const attempt = "attempt"
	b := &review.Bundle{ID: "plan", Items: []*review.Item{{Member: rollout.Member{Name: "leaf"}}}}
	empty, err := verificationHistory(ctx, root, attempt, b)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("unverified: %v %v", empty, err)
	}
	now := time.Now().UTC()
	save := func(status string, when time.Time) string {
		t.Helper()
		id, err := saveVerification(ctx, root, attempt, b.ID, []deploy.Verification{{Switch: "leaf", Status: status, Detail: "private"}}, when)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	newest := save("verified", now)
	oldest := save("unconfirmed", now.Add(-time.Minute))
	rows, err := verificationHistory(ctx, root, attempt, b)
	if err != nil || len(rows) != 2 || rows[0].ID != oldest || rows[1].ID != newest {
		t.Fatalf("history: %v %v", rows, err)
	}
	raw, err := json.Marshal(executionReview{History: rows, ServiceStatus: serviceNotVerified})
	if err != nil || !bytes.Contains(raw, []byte(`"service_status":"not_verified"`)) || !bytes.Contains(raw, []byte(`"status":"unconfirmed"`)) || bytes.Contains(raw, []byte("private")) {
		t.Fatalf("service or receipt mismatch: %s", raw)
	}
	b.Items[0].Member.Name = "foreign"
	if _, err := verificationHistory(ctx, root, attempt, b); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("foreign switch: %v", err)
	}
	b.Items[0].Member.Name = "leaf"
	b.ID = "foreign-plan"
	if _, err := verificationHistory(ctx, root, attempt, b); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("foreign plan: %v", err)
	}
	b.ID = "plan"
	path := filepath.Join(root, store.AttemptDir(root, "fabric", attempt, "fabric"), "verifications", newest+".json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verificationHistory(ctx, root, attempt, b); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("modified receipt: %v", err)
	}
}
