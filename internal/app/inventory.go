package app

import (
	"context"
	"database/sql"
	"errors"
	"sync"
)

// Concurrent readers share only the immutable metadata. The owner borrows the
// database for the duration of its own call, so it must not load in a goroutine
// that could outlive environment.Read. Each waiter can cancel independently.
type inventoryRead struct {
	done    chan struct{}
	members []indexedMember
	err     error
}

type inventoryKey struct {
	path, environment, collection, digest string
}

var inventoryReads sync.Map // inventoryKey -> *inventoryRead

func (r *reader) inventory(ctx context.Context, db *sql.DB) ([]indexedMember, error) {
	key := inventoryKey{r.path, r.q.Environment, r.q.Collection, r.digest}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		call := &inventoryRead{done: make(chan struct{}), err: context.Canceled}
		value, loaded := inventoryReads.LoadOrStore(key, call)
		if !loaded {
			defer close(call.done)
			defer inventoryReads.Delete(key)
			call.members, call.err = loadInventory(ctx, db, r.q.Collection, r.memberCount)
			return call.members, call.err
		}
		owner, ok := value.(*inventoryRead)
		if !ok {
			return nil, errors.New("fabric: invalid inventory read")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-owner.done:
			if errors.Is(owner.err, context.Canceled) || errors.Is(owner.err, context.DeadlineExceeded) {
				continue
			}
			return owner.members, owner.err
		}
	}
}
