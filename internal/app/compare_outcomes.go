package app

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// CompareOutcomes preserves the full-source comparison contract while checking
// recoveries against the same history and generation as risk.compare.
func CompareOutcomes(ctx context.Context, path, env, before, after, beforeEval, afterEval string) ([]assess.Transition, error) {
	if op.DeviceAuthorization(ctx) != nil {
		return nil, op.ErrDenied
	}
	if before == "" || after == "" || (beforeEval == "") != (afterEval == "") || before == after && beforeEval == afterEval {
		return nil, op.ErrArguments
	}
	ctx = environment.WithPrivateEnvironment(ctx, env)
	var changes []assess.Transition
	err := environment.Read(ctx, path, func(db *sql.DB) error {
		read := func(id, version string) ([]assess.Observation, error) {
			return environment.EvaluatedOutcomesInView(ctx, db, environment.CollectionRef{Environment: env, Module: "fabric", ID: id}, version, nil)
		}
		a, err := read(before, beforeEval)
		if err != nil {
			return fmt.Errorf("读取较早批次的对象评估: %w", err)
		}
		b, err := read(after, afterEval)
		if err != nil {
			return fmt.Errorf("读取较晚批次的对象评估: %w", err)
		}
		advances, err := batchPairAdvances(ctx, db, before, after)
		if err != nil {
			return err
		}
		changes = assess.Compare(a, b)
		return checkTransitions(ctx, db, changes, env, before, after, beforeEval, afterEval, advances)
	})
	if err != nil {
		return nil, err
	}
	return changes, nil
}

func currentTransition(historical assess.Transition, now time.Time, batchNotNewer bool) assess.Transition {
	current := historical.Current(now, riskMaxAge)
	if current.State == "resolved" && current.After.Policy != operationalDigest {
		current.State, current.Reason = "incomparable", "policy_changed"
	}
	if current.State == "resolved" && batchNotNewer {
		current.State, current.Reason = "incomparable", "batch_not_newer"
	}
	return current
}

func batchAdvances(before, after, a, b string) bool {
	return a != "" && b != "" && (a < b || a == b && before < after)
}

func batchPairAdvances(ctx context.Context, db *sql.DB, before, after string) (bool, error) {
	var a, b string
	const clocks = `SELECT coalesce(nullif(x.finished_at,''),x.started_at),coalesce(nullif(y.finished_at,''),y.started_at)
 FROM collections x JOIN collections y ON y.collection_id=?2 WHERE x.collection_id=?1`
	if err := db.QueryRowContext(ctx, clocks, before, after).Scan(&a, &b); err != nil {
		return false, err
	}
	return batchAdvances(before, after, a, b), nil
}

func checkTransitions(ctx context.Context, db *sql.DB, changes []assess.Transition, env, before, after, beforeEval, afterEval string, advances bool) error {
	var checks []recoveryCheck
	now := time.Now().UTC()
	for i, t := range changes {
		changes[i] = currentTransition(t, now, !advances)
		if changes[i].State == "resolved" {
			checks = append(checks, recoveryCheck{i, t.After})
		}
	}
	if len(checks) == 0 {
		return nil
	}
	// Validate the selected projections before allowing any positive recovery.
	// Legacy evaluations remain readable and cannot establish a current pass.
	for _, side := range []struct{ collection, evaluation string }{{before, beforeEval}, {after, afterEval}} {
		r := reader{action: "risk.compare", q: InsightRequest{Environment: env, Collection: side.collection, Evaluation: side.evaluation}}
		if err := r.selectMembers(ctx, db); err != nil {
			return err
		}
		if r.policy != operationalDigest {
			return environment.ErrReplayUnavailable
		}
	}
	for chunk := range slices.Chunk(checks, 128) {
		if err := checkRecoveries(ctx, db, after, before, chunk, func(i int, reason string) {
			changes[i].State, changes[i].Reason = "incomparable", reason
		}); err != nil {
			return err
		}
	}
	return ctx.Err()
}
