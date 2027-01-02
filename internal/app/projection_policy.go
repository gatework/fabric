package app

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/store/environment"
)

// The digest includes the complete serialized catalog, projection and time
// horizon. These values come from released binaries, not the rule name alone.
const (
	rulesV6  = "fabric.operational.v6"
	digestV6 = "8a8a02d8b6d696af4c36c445df4754d9965bf611f522dab4044f22a4ee07a854"
	rulesV4  = "fabric.operational.v4"
	digestV4 = "92dfb105b187bed0a68104c44ad3f830ecbd646ed26269146861fd7a4151f7c0"
	rulesV5  = "fabric.operational.v5"
	digestV5 = "e9a8965f392d65b6eb29929feb205dc9c8236493675ad463ae8237e4683672a0"
)

// A newer object projection can retain outcomes frozen under older policies.
// The reverse is unsafe because the required observations may not exist.
func validProjectionPolicy(version int, digest string) bool {
	switch digest {
	case digestV4, digestV5:
		return version >= 4
	case digestV6:
		return version >= 5
	case operationalDigest:
		return version == projectionVersion
	default:
		return false
	}
}

func policyVersion(digest string) string {
	switch digest {
	case operationalDigest:
		return rules
	case digestV6:
		return rulesV6
	case digestV5:
		return rulesV5
	case digestV4:
		return rulesV4
	default:
		return ""
	}
}

// Reconstruct the frozen projection-4 and projection-5 catalogs. The different evidence
// requirements are guarded by a digest test against each released catalog.
func policyRules(digest string) []RuleDescriptor {
	version := policyVersion(digest)
	if version == "" {
		return nil
	}
	catalog := ArchivedRules()
	for i := range catalog {
		d := &catalog[i]
		d.Version = version
		if version != rules {
			if d.ID == string(check.RuleLinkMissing) {
				d.Title = "意图互联在 CDP 中不可见"
			}
			legacy := func(dim string) bool { return dim == "lldp" }
			d.Dimensions = slices.DeleteFunc(d.Dimensions, legacy)
			for j := range d.Resources {
				res := &d.Resources[j]
				res.Dimensions = slices.DeleteFunc(res.Dimensions, legacy)
			}
		}
		switch {
		case runtimeOnlyMember(d.ID, digest):
			d.Dimensions = []string{string(device.DimVPC)}
		case version != rules && version != rulesV6 && d.ID == string(check.RuleDuplicateIP):
			d.Dimensions = []string{string(device.DimMACIPs)}
		}
	}
	return catalog
}

// Compare the rebuilt member against the frozen row set before sealing.
// The primary key ensures distinct rows. Check their count to catch missing
// outcomes without a separate lookup for each object.
func (w *indexWriter) verifyOutcomes(ctx context.Context) error {
	rows, err := w.tx.QueryContext(ctx, `SELECT subject,rule,status,severity,policy,coalesce(observation_id,''),observed_at,supporting_at,proofs
 FROM private_evaluation_rows WHERE evaluation_id=? AND device_key=? AND collection_id=?`, w.evaluation, w.key, w.id)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var subject, rule, status, severity, policy, observation, at, support, data string
		if err := rows.Scan(&subject, &rule, &status, &severity, &policy, &observation, &at, &support, &data); err != nil {
			return err
		}
		key := [2]string{subject, rule}
		o, ok := w.outcomes[key]
		if !ok || status != o.Status || severity != o.Severity || policy != o.Policy || observation != o.ObservationID ||
			!equalClock(o.ObservedAt, at) || !equalClock(o.SupportingAt, support) {
			return errEvaluationMismatch
		}
		proofs, err := environment.DecodeProofs(data)
		if err != nil {
			return err
		}
		slices.SortFunc(o.Evidence, func(a, b assess.Proof) int { return strings.Compare(a.Dimension, b.Dimension) })
		if !slices.EqualFunc(proofs, o.Evidence, func(a, b assess.Proof) bool {
			return a.Dimension == b.Dimension && a.ObservationID == b.ObservationID && a.Quality == b.Quality && a.ObservedAt.Equal(b.ObservedAt)
		}) {
			return errEvaluationMismatch
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(w.outcomes) != count {
		return errEvaluationMismatch
	}
	return nil
}

func equalClock(at time.Time, stored string) bool {
	if at.IsZero() {
		return stored == ""
	}
	parsed, err := time.Parse(time.RFC3339Nano, stored)
	return err == nil && parsed.Equal(at)
}
