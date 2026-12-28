package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/baseline"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// ReferenceInfo identifies one immutable, locally registered document.
type ReferenceInfo struct {
	Kind         string `json:"kind"`
	Version      string `json:"version"`
	Digest       string `json:"digest"`
	RegisteredAt string `json:"registered_at"`
	RegisteredBy string `json:"registered_by,omitempty"`
	Active       bool   `json:"active,omitempty"`
}

const referenceDDL = `
CREATE TABLE IF NOT EXISTS fabric_references(
 kind TEXT NOT NULL, version TEXT NOT NULL, digest TEXT NOT NULL, body BLOB NOT NULL,
 registered_at TEXT NOT NULL, registered_by TEXT NOT NULL,
 PRIMARY KEY(kind, version), UNIQUE(kind,version,digest)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fabric_active_references(
 kind TEXT PRIMARY KEY,version TEXT NOT NULL,digest TEXT NOT NULL,
 FOREIGN KEY(kind,version,digest) REFERENCES fabric_references(kind,version,digest)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fabric_batch_references(
 collection_id TEXT NOT NULL REFERENCES collections ON DELETE CASCADE,
 kind TEXT NOT NULL, version TEXT NOT NULL, digest TEXT NOT NULL,
 PRIMARY KEY(collection_id,kind),
 FOREIGN KEY(kind,version,digest) REFERENCES fabric_references(kind,version,digest)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS fabric_reference_frozen BEFORE UPDATE ON fabric_references
 BEGIN SELECT RAISE(ABORT,'immutable reference'); END;
CREATE TRIGGER IF NOT EXISTS fabric_version_frozen BEFORE DELETE ON fabric_references
 BEGIN SELECT RAISE(ABORT,'immutable reference'); END;
CREATE TRIGGER IF NOT EXISTS fabric_selection_frozen BEFORE UPDATE ON fabric_batch_references
 BEGIN SELECT RAISE(ABORT,'immutable selection'); END;
CREATE TRIGGER IF NOT EXISTS fabric_selection_closed BEFORE INSERT ON fabric_batch_references
 WHEN EXISTS(SELECT 1 FROM collection_hash WHERE collection_id=NEW.collection_id)
 BEGIN SELECT RAISE(ABORT,'batch already published'); END;
CREATE TRIGGER IF NOT EXISTS fabric_selection_retained BEFORE DELETE ON fabric_batch_references
 WHEN EXISTS(SELECT 1 FROM collections WHERE collection_id=OLD.collection_id)
 BEGIN SELECT RAISE(ABORT,'batch not retired'); END;`

var versionName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func referenceWrite(ctx context.Context, path, name string, fn func(*sql.Tx) error) (err error) {
	db, err := environment.OpenWriter(ctx, path, name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	return db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, referenceDDL); err != nil {
			return err
		}
		if err := environment.RegisterPrivateIndexes(ctx, tx, "fabric_batch_references"); err != nil {
			return err
		}
		return fn(tx)
	})
}

// RegisterReference records exactly the inspected bytes. An active version is
// changed only by a separate, digest-bound local activation.
func RegisterReference(ctx context.Context, path, name, kind, version string, body []byte) (ReferenceInfo, error) {
	var ref ReferenceInfo
	if !versionName.MatchString(version) || len(body) == 0 || len(body) > 16<<20 {
		return ref, op.ErrArguments
	}
	switch kind {
	case "intent":
		if _, err := fabric.DecodeIntent(body); err != nil {
			return ref, errors.New("fabric: invalid intent")
		}
	case "baseline":
		if _, err := baseline.Decode(body); err != nil {
			return ref, errors.New("fabric: invalid baseline")
		}
	default:
		return ref, op.ErrArguments
	}
	ref = ReferenceInfo{Kind: kind, Version: version, Digest: string(evidence.DigestOf(body)), RegisteredAt: time.Now().UTC().Format(time.RFC3339Nano), RegisteredBy: fmt.Sprintf("uid-%d", os.Geteuid())}
	err := referenceWrite(ctx, path, name, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO fabric_references(kind,version,digest,body,registered_at,registered_by) VALUES(?,?,?,?,?,?)`, kind, version, ref.Digest, body, ref.RegisteredAt, ref.RegisteredBy)
		return err
	})
	return ref, err
}

// ActivateReference selects an existing version, verifying the content again.
func ActivateReference(ctx context.Context, path, name, kind, version, digest string) (ReferenceInfo, error) {
	var ref ReferenceInfo
	err := referenceWrite(ctx, path, name, func(tx *sql.Tx) error {
		var body []byte
		err := tx.QueryRowContext(ctx, `SELECT kind,version,digest,registered_at,registered_by,body FROM fabric_references WHERE kind=? AND version=? AND digest=?`, kind, version, digest).Scan(&ref.Kind, &ref.Version, &ref.Digest, &ref.RegisteredAt, &ref.RegisteredBy, &body)
		if err != nil {
			return err
		}
		if string(evidence.DigestOf(body)) != digest {
			return environment.ErrReplayUnavailable
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO fabric_active_references(kind,version,digest) VALUES(?,?,?) ON CONFLICT(kind) DO UPDATE SET version=excluded.version,digest=excluded.digest`, kind, version, digest)
		ref.Active = err == nil
		return err
	})
	return ref, err
}

func hasReferences(ctx context.Context, db *sql.DB) (bool, error) {
	var exists bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='fabric_references')`).Scan(&exists)
	return exists, err
}

// References returns registration metadata only, in deterministic order.
func References(ctx context.Context, path, name string, active bool) ([]ReferenceInfo, error) {
	refs := []ReferenceInfo{}
	ctx = environment.WithPrivateEnvironment(ctx, name)
	err := environment.Read(ctx, path, func(db *sql.DB) error {
		if ok, err := hasReferences(ctx, db); err != nil || !ok {
			return err
		}
		rows, err := db.QueryContext(ctx, `SELECT r.kind,r.version,r.digest,r.registered_at,r.registered_by,a.kind IS NOT NULL
   FROM fabric_references r LEFT JOIN fabric_active_references a USING(kind,version,digest)
   WHERE NOT ? OR a.kind IS NOT NULL ORDER BY r.kind,r.version`, active)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ref ReferenceInfo
			if err := rows.Scan(&ref.Kind, &ref.Version, &ref.Digest, &ref.RegisteredAt, &ref.RegisteredBy, &ref.Active); err != nil {
				return err
			}
			refs = append(refs, ref)
		}
		return rows.Err()
	})
	if errors.Is(err, fs.ErrNotExist) {
		return []ReferenceInfo{}, nil
	}
	return refs, err
}

// BindReferences adds the frozen selection to the same transaction as the
// first member. It never resolves the active version at publication time.
func BindReferences(member *environment.Member, refs []ReferenceInfo) {
	if len(refs) == 0 {
		return
	}
	index := member.Index
	pinned := slices.Clone(refs)
	member.Index = func(ctx context.Context, tx *sql.Tx, id string) error {
		if index != nil {
			if err := index(ctx, tx, id); err != nil {
				return err
			}
		}
		for _, ref := range pinned {
			var body []byte
			if err := tx.QueryRowContext(ctx, "SELECT body FROM fabric_references WHERE kind=? AND version=? AND digest=?", ref.Kind, ref.Version, ref.Digest).Scan(&body); err != nil {
				return err
			}
			if string(evidence.DigestOf(body)) != ref.Digest {
				return environment.ErrReplayUnavailable
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO fabric_batch_references(collection_id,kind,version,digest) VALUES(?,?,?,?)", id, ref.Kind, ref.Version, ref.Digest); err != nil {
				return err
			}
		}
		return nil
	}
}

type documents struct {
	intent   *fabric.Intent
	baseline *baseline.Profile
}

func (r *reader) references(ctx context.Context, db *sql.DB) (documents, error) {
	var docs documents
	if ok, err := hasReferences(ctx, db); err != nil || !ok {
		return docs, err
	}
	rows, err := db.QueryContext(ctx, `SELECT r.kind,r.version,r.digest,r.registered_at,r.body
 FROM fabric_batch_references b JOIN fabric_references r USING(kind,version,digest)
 WHERE b.collection_id=? ORDER BY r.kind`, r.q.Collection)
	if err != nil {
		return docs, err
	}
	defer rows.Close()
	for rows.Next() {
		var ref ReferenceInfo
		var body []byte
		if err := rows.Scan(&ref.Kind, &ref.Version, &ref.Digest, &ref.RegisteredAt, &body); err != nil {
			return docs, err
		}
		if string(evidence.DigestOf(body)) != ref.Digest {
			return docs, environment.ErrReplayUnavailable
		}
		switch ref.Kind {
		case "baseline":
			docs.baseline, err = baseline.Decode(body)
		case "intent":
			docs.intent, err = fabric.DecodeIntent(body)
		default:
			return docs, environment.ErrReplayUnavailable
		}
		if err != nil {
			return docs, environment.ErrReplayUnavailable
		}
		r.page.References = append(r.page.References, ref)
	}
	return docs, rows.Err()
}
