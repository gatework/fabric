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
	done chan struct{}
	data inventoryData
	err  error
}

type inventoryKey struct {
	path, environment, collection, digest string
}

var inventoryReads sync.Map // inventoryKey -> *inventoryRead

func (r *reader) inventory(ctx context.Context, db *sql.DB) ([]indexedMember, error) {
	before := r.action == "risk.compare" && r.q.Evaluation == r.q.Before
	data, err := r.inventoryData(ctx, db, before)
	if err != nil {
		return nil, err
	}
	if before {
		r.priorInventory = data
	}
	return data.members, nil
}

func (r *reader) inventoryData(ctx context.Context, db *sql.DB, remember bool) (*inventoryData, error) {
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
			call.err = call.data.read(ctx, db, r.q.Collection, r.memberCount, r.priorInventory, remember)
			return &call.data, call.err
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
			return &owner.data, owner.err
		}
	}
}
