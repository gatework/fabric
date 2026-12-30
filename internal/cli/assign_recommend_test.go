package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/gatework/fabric/internal/review"
)

func TestAssignNetworkDualPreviewAndSave(t *testing.T) {
	t.Parallel()
	intent, snap := assignmentFixture(t)
	body, err := os.ReadFile(intent)
	if err != nil {
		t.Fatal(err)
	}
	body = bytes.Replace(body, []byte("name: web"), []byte("name: PROD"), 1)
	if err = os.WriteFile(intent, body, 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	id := ownedResourceSnapshot(t, &e, snap)
	args := []string{"assign", "--server", "APP01", "--network", "PROD", "--dual", "--intent", intent, "--snapshot", id, "--json", "-o", t.TempDir()}
	read := func(args []string) assignmentReport {
		t.Helper()
		var env struct{ Result assignmentReport }
		out.Reset()
		if code := runFixture(t, args, e); code != ExitOK {
			t.Fatalf("assign %d %s %s", code, out.String(), diag.String())
		}
		if err := json.Unmarshal(out.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
		return env.Result
	}
	preview := read(args)
	if preview.Saved || !preview.DryRun || preview.Revision != intentRevision(t, intent) || preview.Snapshot == "" || preview.Recommendation == nil || preview.Recommendation.State != "selected" || len(preview.Wiring) != 1 || preview.Wiring[0].Kind != "vpc" || len(preview.Wiring[0].Members) != 2 || preview.Wiring[0].VLANs != "100" || len(preview.Commands) != 2 {
		t.Fatalf("bad preview %+v", preview)
	}
	if _, err := os.Stat(intent + ".bak"); !os.IsNotExist(err) {
		t.Fatal("preview created backup")
	}
	if preview.Handoff.Owner != "cli" || preview.Handoff.Action != "preview" || preview.PreviewDigest == "" {
		t.Fatalf("preview missing owner or digest %+v", preview)
	}
	args = append(args, "--save", "--revision", preview.Revision, "--confirm", preview.PreviewDigest, "--idempotency-key", "dual-001")
	saved := read(args)
	if !saved.Committed || !saved.Saved || !saved.Confirmed || saved.PreviewDigest != preview.PreviewDigest || saved.DryRun || saved.PlanID == "" || saved.Snapshot != preview.Snapshot || !reflect.DeepEqual(preview.Wiring, saved.Wiring) || saved.Handoff.Action == "" || strings.Contains(saved.Handoff.Message, "--apply") {
		t.Fatalf("wrong save %+v", saved)
	}
}

func TestAssignNetworkRefusal(t *testing.T) {
	t.Parallel()
	intent, snap := assignmentFixture(t)
	before := intentRevision(t, intent)
	base := []string{"assign", "--server", "APP01", "--intent", intent}
	for _, extra := range [][]string{
		{"--network", "web", "--dual", "--save", "--revision", before, "--confirm", before, "--idempotency-key", "unpinned"},
		{"--switch", "DC1-LEF01", "--port", "auto", "--vlans", "100", "--save", "--revision", before, "--confirm", before, "--idempotency-key", "unpinned"},
		{"--network", "web", "--dual", "--port", "auto"},
		{"--network", "web", "--extend-networks"},
		{"--network", "web", "--member", "DC1-LEF01:auto"},
		{"--member", "DC1-LEF01:auto", "--port", "Eth1/8"},
		{"--network", "web", "--vlans", "100,200"},
		{"--network", "web", "--vpc-domain", "10"},
		{"--network", "web", "--vlan", "65636"},
		{"--network", "web", "--tenant", ""},
		{"--dual"},
	} {
		if code, _, _ := runCLI(t, append(base, extra...)...); code != ExitError {
			t.Fatalf("invalid flags %v exit %d", extra, code)
		}
	}
	for _, tc := range []struct {
		flags []string
		state string
	}{
		{[]string{"--network", "web"}, "targets_ambiguous"},
		{[]string{"--network", "PROD", "--dual"}, "network_not_found"},
		{[]string{"--network", "web", "--dual", "--plane", "absent", "--save", "--revision", before, "--confirm", before, "--idempotency-key", "bad-plane"}, "no_eligible_target"},
		{[]string{"--network", "web", "--dual", "--profile", "app-access"}, "profile_conflict"},
		{[]string{"--network", "web", "--dual", "--profile", "absent"}, "profile_not_found"},
	} {
		args := append(append(base, "<capture>", snap, "--json"), tc.flags...)
		code, out, msg := runCLI(t, args...)
		var doc struct{ Result assignmentReport }
		if err := json.Unmarshal([]byte(out), &doc); err != nil || code != ExitIncomplete || doc.Result.Saved || doc.Result.Recommendation == nil || doc.Result.Recommendation.State != tc.state || doc.Result.Handoff.Action != "blocked" {
			t.Fatalf("%v exit %d %v %s %s", tc.flags, code, err, out, msg)
		}
	}
	if intentRevision(t, intent) != before {
		t.Fatal("refused assignment changed intent")
	}
	if _, err := os.Stat(intent + ".bak"); !os.IsNotExist(err) {
		t.Fatal("refused assignment created backup")
	}
}

func TestAssignMissingSnapshotNamesRequiredEvidence(t *testing.T) {
	t.Parallel()
	path := intentCopy(t)
	args := []string{"assign", "--server", "APP01", "--network", "web", "--dual", "--intent", path}
	code, out, msg := runCLI(t, append(args, "--json")...)
	var doc struct{ Result assignmentReport }
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != ExitIncomplete || doc.Result.Recommendation == nil || doc.Result.Saved || !doc.Result.DryRun {
		t.Fatalf("invalid refusal: %v %d %s %s", err, code, out, msg)
	}
	rec := doc.Result.Recommendation
	if len(rec.Candidates) != 1 || len(rec.Candidates[0].Targets) != 2 || !strings.Contains(rec.Reason, "授权") || !strings.Contains(rec.Reason, "重新预览") {
		t.Fatalf("missing guidance: %+v", rec)
	}
	for _, p := range rec.Candidates[0].Targets {
		if len(p.Missing) != 5 || p.Port != "" || p.Switch == "" {
			t.Fatalf("incomplete scope %+v", p)
		}
	}
	code, out, msg = runCLI(t, args...)
	for _, want := range []string{"DC1-LEF01", "DC1-LEF02", "macs", "port_channels", "vpc", "重新预览"} {
		if code != ExitIncomplete || !strings.Contains(out, want) {
			t.Fatalf("omitted %s: %d %s %s", want, code, out, msg)
		}
	}
}

func TestProvisionHandoff(t *testing.T) {
	t.Parallel()
	for owner, want := range map[string]string{"cli": "cli_review", "motor": "motor_review", "": "owner_unconfirmed", "mixed": "owner_unconfirmed"} {
		h := provisionHandoff(nil, &review.Provisioned{Bundle: &review.Bundle{ExecutionOwner: owner, ID: "plan"}}, review.ProvisionReceipt{Saved: true, PlanID: "plan"})
		if h.Action != want || strings.Contains(h.Message, "--apply") {
			t.Errorf("%q: %+v", owner, h)
		}
	}
}
