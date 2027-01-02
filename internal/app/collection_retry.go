package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
)

// A retry cannot infer scope from the commands that happened to run: a
// disconnected device may never have reached the last requested probe.
type collectionScope struct {
	Dimensions    []evidence.Dimension
	AutoDiscovery bool `json:",omitzero"`
	Optional      bool
	Workers       int
}
type scopeKeyPlan struct{}
type retryKey struct{}
type retryOrigin struct{ source, job string }

// WithCollectionPlan pins the selected dimensions before the first session opens.
func WithCollectionPlan(ctx context.Context, dims []evidence.Dimension, optional, auto bool, workers int) context.Context {
	return context.WithValue(ctx, scopeKeyPlan{}, collectionScope{Dimensions: slices.Clone(dims), AutoDiscovery: auto, Optional: optional, Workers: workers})
}

// WithCollectionRetry carries the already claimed parent through publication.
func WithCollectionRetry(ctx context.Context, source, job string) context.Context {
	return context.WithValue(ctx, retryKey{}, retryOrigin{source, job})
}

// IsCollectionRetry reports whether this collection consumed its retry.
func IsCollectionRetry(ctx context.Context) bool {
	origin, _ := ctx.Value(retryKey{}).(retryOrigin)
	return origin.source != ""
}

const collectionScopeDDL = `
CREATE TABLE IF NOT EXISTS fabric_collection_scope(
 collection_id TEXT PRIMARY KEY REFERENCES collections ON DELETE CASCADE,
 plan BLOB NOT NULL, digest TEXT NOT NULL, parent TEXT NOT NULL, job TEXT NOT NULL, claimed TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;`

func scopeDigest(id string, data []byte, parent, job string) string {
	return string(evidence.NewHasher("fabric/collection-scope/v1").String("collection", id).String("plan", string(data)).String("parent", parent).String("job", job).Sum())
}

// BindCollectionPlan runs once, in the same transaction as the first member.
func BindCollectionPlan(ctx context.Context, member *environment.Member) {
	plan, ok := ctx.Value(scopeKeyPlan{}).(collectionScope)
	if !ok {
		return
	}
	origin, _ := ctx.Value(retryKey{}).(retryOrigin)
	index := member.Index
	member.Index = func(ctx context.Context, tx *sql.Tx, id string) error {
		if index != nil {
			if err := index(ctx, tx, id); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, collectionScopeDDL); err != nil {
			return err
		}
		if err := environment.RegisterPrivateIndexes(ctx, tx, "fabric_collection_scope"); err != nil {
			return err
		}
		if origin.source != "" {
			var job string
			if err := tx.QueryRowContext(ctx, "SELECT claimed FROM fabric_collection_scope WHERE collection_id=?", origin.source).Scan(&job); err != nil {
				return err
			}
			if job == "" || job != origin.job {
				return environment.ErrReplayUnavailable
			}
		}
		data, err := json.Marshal(plan)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO fabric_collection_scope(collection_id,plan,digest,parent,job) VALUES(?,?,?,?,?)", id, data, scopeDigest(id, data, origin.source, origin.job), origin.source, origin.job)
		return err
	}
}

// ErrRetryUnavailable means the original scope cannot be safely dispatched.
var ErrRetryUnavailable = errors.New("fabric: original collection scope unavailable or retry already claimed")

func retryScope(ctx context.Context, db *sql.DB, id string) (collectionScope, error) {
	var p collectionScope
	var present bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='fabric_collection_scope')").Scan(&present); err != nil {
		return p, err
	}
	if !present {
		return p, ErrRetryUnavailable
	}
	var data []byte
	var digest string
	err := db.QueryRowContext(ctx, `SELECT plan,s.digest FROM fabric_collection_scope s JOIN collections USING(collection_id)
 WHERE collection_id=? AND module='fabric' AND claimed='' AND parent='' AND job=''`, id).Scan(&data, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrRetryUnavailable
	}
	if err != nil {
		return p, err
	}
	if digest != scopeDigest(id, data, "", "") || json.Unmarshal(data, &p) != nil || !p.valid() {
		return p, ErrRetryUnavailable
	}
	return p, nil
}

func (p collectionScope) valid() bool {
	if p.Workers < 1 || len(p.Dimensions) == 0 || p.Dimensions[0] != device.DimConfig {
		return false
	}
	if p.AutoDiscovery {
		return slices.Equal(p.Dimensions, append(device.Dimensions(), device.DimLLDP))
	}
	if p.Optional {
		return slices.Equal(p.Dimensions, append(device.Dimensions(), device.DimLLDP)) || slices.Equal(p.Dimensions, device.Dimensions())
	}
	for i, d := range p.Dimensions {
		if (d != device.DimLLDP && !slices.Contains(device.Dimensions(), d)) || slices.Contains(p.Dimensions[:i], d) {
			return false
		}
	}
	return true
}

// RetrySettings is an upper bound, never a reason to increase an existing cap.
func RetrySettings(ctx context.Context, path, name, id string) (int, bool, error) {
	var auto bool
	var workers int
	err := environment.Read(environment.WithPrivateEnvironment(ctx, name), path, func(db *sql.DB) error {
		p, err := retryScope(ctx, db, id)
		workers = min(2, p.Workers)
		auto = p.AutoDiscovery
		return err
	})
	return workers, auto, err
}

// RetryCollectionTargets returns private historical identities, never selectors
// supplied by a client. Callers must rebind the inventory and check grants.
func RetryCollectionTargets(ctx context.Context, path, name, id string) ([]nd.Device, []string, error) {
	ctx = environment.WithPrivateEnvironment(ctx, name)
	ref := environment.CollectionRef{Environment: name, Module: "fabric", ID: id}
	var targets []nd.Device
	var p collectionScope
	err := environment.Read(ctx, path, func(db *sql.DB) error {
		plan, err := retryScope(ctx, db, id)
		if err != nil {
			return err
		}
		p = plan
		keys, err := interruptedKeys(ctx, db, id)
		if err != nil {
			return err
		}
		for _, key := range keys {
			m, err := environment.PinnedMemberInView(ctx, db, ref, key)
			if err != nil {
				return err
			}
			if m.Device.Platform == nxos.Platform && fleet.CanRetryCollection(m.Receipt) {
				targets = append(targets, m.Device)
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(targets) == 0 {
		return nil, nil, ErrRetryUnavailable
	}
	slices.SortFunc(targets, nd.Compare)
	var dims []string
	if !p.Optional || !slices.Contains(p.Dimensions, device.DimLLDP) {
		for _, d := range p.Dimensions {
			dims = append(dims, string(d))
		}
	}
	return targets, dims, nil
}

func interruptedKeys(ctx context.Context, db *sql.DB, id string) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT device_key FROM members WHERE collection_id=? AND failure IN (?,?) ORDER BY device_key", id, failure.CodeTimeout, failure.CodeClosed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// ClaimCollectionRetry serializes CLI and gateway dispatch across processes.
// Once dispatched, an ambiguous outcome must be reconciled, never reissued.
func ClaimCollectionRetry(ctx context.Context, path, name, source, job string) (err error) {
	if job == "" || source == "" {
		return ErrRetryUnavailable
	}
	db, err := environment.OpenWriter(ctx, path, name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	return db.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "UPDATE fabric_collection_scope SET claimed=? WHERE collection_id=? AND parent='' AND claimed=''", job, source)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err == nil && n != 1 {
			return ErrRetryUnavailable
		}
		return err
	})
}
