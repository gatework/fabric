package app

import (
	"context"
	"database/sql"
	"errors"

	"golang.org/x/sync/singleflight"
)

// Share only concurrent decoding of identical immutable members. The collection
// digest covers the complete member metadata. The group retains neither results
// nor authorizations once the read completes.
var inventoryReads singleflight.Group

func (r *reader) inventory(ctx context.Context, db *sql.DB) ([]indexedMember, error) {
	key := r.path + "\x00" + r.q.Environment + "\x00" + r.q.Collection + "\x00" + r.digest
	value, err, shared := inventoryReads.Do(key, func() (any, error) {
		return loadInventory(ctx, db, r.q.Collection)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if shared && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		// The leading invocation's cancellation does not cancel other users.
		return loadInventory(ctx, db, r.q.Collection)
	}
	if err != nil {
		return nil, err
	}
	members, ok := value.([]indexedMember)
	if !ok {
		return nil, errors.New("fabric: unexpected inventory result")
	}
	return members, nil
}
