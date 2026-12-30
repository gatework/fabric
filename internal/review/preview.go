package review

import (
	"encoding/json"
	"time"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/provision"
)

// PreviewInput identifies the request before automatic resource allocation.
// Source identifies the resolved intent target, never a temporary wiring file.
type PreviewInput struct {
	Environment string
	Operation   string
	Source      evidence.Digest
	PlanStore   evidence.Digest
	Revision    string
	Snapshot    evidence.Digest
	Parameters  map[string][]string
	Sheet       *provision.AssignmentSheet
	Record      governance.Record
}

// PreviewDigest binds the reviewed request and the actual proposed publication.
// It deliberately cannot stand in for a plan ID or deployment authorization.
func (p *Provisioned) PreviewDigest(input PreviewInput) (string, error) {
	intent, err := fabric.EncodeIntent(p.Intent)
	if err != nil {
		return "", err
	}
	ttl := input.Record.ExpiresAt.Sub(input.Record.CreatedAt)
	input.Record.CreatedAt, input.Record.ExpiresAt = time.Time{}, time.Time{}
	var bundle *Bundle
	var plans []change.Envelope
	if p.Bundle != nil {
		// Real publication timestamps and integrity digests must stay intact.
		// Only this comparison copy drops the clock and its derived IDs.
		copyBundle := *p.Bundle
		copyBundle.ID, copyBundle.CreatedAt = "", time.Time{}
		copyBundle.Change.CreatedAt, copyBundle.Change.ExpiresAt = time.Time{}, time.Time{}
		bundle = &copyBundle
		for _, item := range bundle.Items {
			env, err := item.Plan.Envelope()
			if err != nil {
				return "", err
			}
			env.Meta.Created, env.Digest = time.Time{}, ""
			plans = append(plans, env)
		}
	}
	body, err := json.Marshal([]any{
		"fabric/provision/preview/v1", input, ttl, evidence.DigestOf(intent),
		p.Result, p.Unobserved, bundle, plans,
	})
	if err != nil {
		return "", err
	}
	return string(evidence.DigestOf(body)), nil
}
