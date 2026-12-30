package app

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func TestWorkflowImpactSelectedIDKeepsSite(t *testing.T) {
	t.Parallel()
	layout := nboot.Env{App: "fabric", Environ: map[string]string{"GATEWORK_DATA_HOME": t.TempDir()}}
	at := time.Now().UTC().Add(-time.Minute)
	first := member(t, 1, "Up", at, true)
	other := member(t, 2, "Up", at, false)
	other.Receipt.Device.Site = "dc2"
	second, proofs, err := environment.AttestCommands(other.Receipt, other.Capture)
	if err != nil {
		t.Fatal(err)
	}
	IndexMember(&second, rebuildSwitch(t.Context(), environment.VerifiedMember{Member: second, Proofs: proofs}), proofs)
	path := domainPublish(t, layout.DatabaseTarget("lab"), "two-sites", at, first, second)

	// A local user can select by hostname without requesting any IP fields.
	caller, err := op.ScopeCaller(op.Caller{Environment: "lab", Actor: "reader", PolicyDigest: "v1", Fields: map[string]bool{"hostname": true}}, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ctx := op.WithCaller(t.Context(), caller)
	q := WorkflowRequest{Environment: "lab", Task: "impact", Collection: "two-sites", Target: first.Device.Name}
	choices, err := ReadWorkflow(ctx, path, q)
	if err != nil || choices.Choose != "target" || len(choices.Candidates) != 2 {
		t.Fatalf("expected same-name switches in two sites: %+v %v", choices.Candidates, err)
	}
	for i, selected := range choices.Candidates {
		otherSite := choices.Candidates[1-i].Scope.Region
		if selected.Scope.Region == "" || selected.Scope.Region == otherSite {
			t.Fatalf("missing site distinction: %+v", choices.Candidates)
		}
		q.Target, q.TargetID = "", selected.ID
		w, err := ReadWorkflow(ctx, path, q)
		if err != nil || w.Scope.Region != selected.Scope.Region || w.Scope.Devices != 1 || w.Scope.Target != selected.ID || w.ContextRef == "" {
			t.Fatalf("selected %s but got %+v %v", selected.Scope.Region, w.Scope, err)
		}
		for _, req := range []WorkflowRequest{q, {Environment: "lab", ContextRef: w.ContextRef}} {
			p, err := RefreshWorkflow(ctx, path, layout, req, "", nil)
			if err != nil || p.TargetCount != 1 || !slices.Equal(p.Targets, []string{selected.ID}) {
				t.Fatalf("preview for %s selected %v %v", selected.Scope.Region, p.Targets, err)
			}
		}
		wrong := q
		wrong.Region = otherSite
		if _, err := RefreshWorkflow(ctx, path, layout, wrong, "", nil); !errors.Is(err, op.ErrDenied) {
			t.Fatalf("expected rejection for a switch outside %s, got %v", otherSite, err)
		}
	}
}
