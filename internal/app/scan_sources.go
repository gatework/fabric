package app

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

// Verify each required command once per closing transaction. Reads use
// indexed metadata. Only the writer needs to stream the actual bodies.
type recoverySources map[string]struct{}

func (s recoverySources) add(ids ...string) {
	for _, id := range ids {
		if id != "" {
			s[id] = struct{}{}
		}
	}
}

func (s recoverySources) verify(ctx context.Context, tx *sql.Tx) error {
	if len(s) == 0 {
		return nil
	}
	ids, err := json.Marshal(s)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT o.collection_id,o.device_key,o.sequence,o.observation_id,o.command_sha256,p.command,o.body_sha256,o.bytes,b.body
 FROM json_each(?) k CROSS JOIN observations o JOIN private_outputs p USING(observation_id)
 JOIN bodies b ON b.digest=p.digest
 WHERE o.observation_id=k.key AND o.status='complete' AND p.digest=o.body_sha256 AND p.failure=''`, string(ids))
	if err != nil {
		return err
	}
	defer rows.Close()
	var collection, device, id, command string
	var commandDigest, digest evidence.Digest
	var sequence, size int
	var body sql.RawBytes
	for rows.Next() {
		if err := rows.Scan(&collection, &device, &sequence, &id, &commandDigest, &command, &digest, &size, &body); err != nil {
			return err
		}
		if id != environment.ObservationID(collection, device, sequence) || evidence.DigestString(command) != commandDigest ||
			len(body) != size || evidence.DigestOf(body) != digest {
			return errEvaluationMismatch
		}
		delete(s, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(s) != 0 {
		return errEvaluationMismatch
	}
	return nil
}
