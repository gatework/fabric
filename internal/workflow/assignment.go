package workflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/fabric/governance"
	"github.com/gatework/fabric/provision"
	"github.com/gatework/fabric/vendors/nxos"
)

// PrepareAssignment resolves all connections against the same fleet. A refusal
// on any target prevents the whole application from producing a usable plan.
func PrepareAssignment(ctx context.Context, fleet *Fleet, snapshot evidence.Digest, sheet provision.AssignmentSheet, record governance.Record, now time.Time) (*Provisioned, error) {
	if fleet == nil || fleet.Intent == nil {
		return nil, ErrNoIntent
	}
	out, err := provisionRequest(ctx, ProvisionRequest{Intent: fleet.Intent, Fleet: fleet, Snapshot: snapshot, Request: sheet, Change: record, Now: now})
	if err != nil {
		return nil, err
	}
	if len(out.Unobserved) != 0 {
		return nil, fmt.Errorf("workflow: missing configurations for %s", strings.Join(out.Unobserved, ", "))
	}
	b := out.Bundle
	if b == nil {
		return nil, fmt.Errorf("workflow: no observed assignment targets")
	}
	var refusals []error
	for _, refusal := range b.Refused {
		refusals = append(refusals, fmt.Errorf("%s: %s", refusal.Switch, refusal.Reason))
	}
	if err := errors.Join(refusals...); err != nil {
		return nil, err
	}
	if len(b.Items)+b.Unchanged != len(out.Result.Affected) {
		return nil, fmt.Errorf("workflow: not all assignment targets were planned")
	}
	for _, it := range b.Items {
		sw, err := fleet.Switch(it.Member.Name)
		if err != nil {
			return nil, err
		}
		if err := nxos.VerifyAccessCommands(ctx, sw.Config, it.Ops); err != nil {
			return nil, fmt.Errorf("workflow: %s: %w", sw.Name, err)
		}
	}
	b.Wiring = out.Result.Wiring
	b.ID, err = bundleID(b)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SaveAssignment publishes the reviewed wiring and intent under the same lock
// used by the other provisioning commands.
func SaveAssignment(ctx context.Context, intentPath, plans string, original []byte, out *Provisioned) (string, error) {
	if out == nil || out.Bundle == nil {
		return "", fmt.Errorf("workflow: assignment has no reviewed plan")
	}
	return SaveProvision(ctx, intentPath, plans, original, out.Intent, out.Bundle)
}
