package app

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
)

// A pending execution survives process failure and cannot be cleared by an
// unrelated attempt. Only a completed report or a verified recovery seals it.
type changeBoundary struct {
	Pending map[string]bool `json:"pending,omitempty"`
	After   time.Time       `json:"after,omitzero"`
}

// Boundaries affects current evidence only. Fixed snapshots retain their
// historical meaning and are deliberately not consulted here.
type Boundaries map[string]changeBoundary

const boundaryFile = "observation-boundaries.json"

func readBoundaries(ctx context.Context, s *store.Store) (Boundaries, error) {
	current := make(Boundaries)
	data, err := s.Read(ctx, boundaryFile, store.DefaultLimit)
	if errors.Is(err, store.ErrNotFound) {
		return current, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &current); err != nil || current == nil {
		return nil, errors.New("fabric: invalid observation boundaries")
	}
	return current, nil
}

// LoadBoundaries opens an existing environment without creating any directories.
func LoadBoundaries(ctx context.Context, layout nboot.Env, name string) (Boundaries, error) {
	layout.App = "fabric"
	root := layout.Paths(name).Changes()
	if root == "" {
		return Boundaries{}, nil
	}
	s, err := store.OpenExisting(root)
	if errors.Is(err, fs.ErrNotExist) {
		return Boundaries{}, nil
	}
	if err != nil {
		return nil, err
	}
	return readBoundaries(ctx, s)
}

// RecordChange marks the reviewed write set pending before any possible send.
// A nonzero end seals only this attempt. Empty end and non-nil affected are
// never used together. A nil affected set at completion is conservative.
func RecordChange(ctx context.Context, layout nboot.Env, name, attempt string, devices []device.Device, end time.Time, affected map[string]bool) error {
	layout.App = "fabric"
	root := layout.Paths(name).Changes()
	if root == "" || attempt == "" || name == "" {
		return errors.New("fabric: missing change binding")
	}
	s, err := store.Open(root)
	if err != nil {
		return err
	}
	lock, err := s.Lock(ctx, boundaryFile, 5*time.Second)
	if err != nil {
		return err
	}
	defer lock.Close()
	index, err := readBoundaries(ctx, s)
	if err != nil {
		return err
	}
	for _, d := range devices {
		key := cache.DeviceKey(d, d.Labels["view"])
		row := index[key]
		if end.IsZero() {
			if row.Pending == nil {
				row.Pending = map[string]bool{}
			}
			row.Pending[attempt] = true
		} else {
			if !row.Pending[attempt] {
				continue
			}
			delete(row.Pending, attempt)
			if (affected == nil || affected[d.Mgmt.String()]) && end.After(row.After) {
				row.After = end.UTC()
			}
		}
		if len(row.Pending) == 0 && row.After.IsZero() {
			delete(index, key)
		} else {
			index[key] = row
		}
	}
	_, err = s.WriteJSONLimit(ctx, boundaryFile, index, store.DefaultLimit)
	return err
}

// Check rejects mixed captures containing any pre-change command. A replay
// or a refreshed publication timestamp cannot make the original samples newer.
func (b Boundaries) Check(d device.Device, c capture.Capture) error {
	row, ok := b[cache.DeviceKey(d, d.Labels["view"])]
	if !ok {
		return nil
	}
	if len(row.Pending) > 0 {
		return failure.New(failure.CodeIncomplete, "fabric: execution unresolved").Because("change_pending")
	}
	for _, o := range c.Outputs {
		if !o.RecordedAt.After(row.After) {
			return failure.New(failure.CodeDrifted, "fabric: pre-change evidence").Because("change_invalidated")
		}
	}
	return nil
}
