package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/fabric/internal/deploy"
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
