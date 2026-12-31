package app

import (
	"context"
	"database/sql"
	"errors"
	"iter"

	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/store/environment"
)

const taskPipelineThreshold = 64

func (r *reader) taskRoster(ctx context.Context, db *sql.DB, docs documents) (map[string]*taskRegion, error) {
	allowed := make(map[string]bool, len(r.keys))
	for _, k := range r.keys {
		allowed[k] = true
	}
	// Let SQLite retain the hot index pages while this request replays a
	// large roster. The read-only view owns one connection and closes it
	// at the end of the request, including on cancellation.
	if len(r.keys) >= taskPipelineThreshold {
		if _, err := db.ExecContext(ctx, "PRAGMA cache_size=-16384"); err != nil {
			return nil, err
		}
	}
	batch, err := environment.OpenPinnedBatch(ctx, db, environment.CollectionRef{Environment: r.q.Environment, Module: "fabric", ID: r.q.Collection})
	if err != nil {
		return nil, err
	}
	defer batch.Close()
	var decoder *nxos.RosterDecoder
	if len(r.keys) >= taskPipelineThreshold {
		decoder = new(nxos.RosterDecoder)
	}
	regions := map[string]*taskRegion{}
	for member, err := range taskMembers(ctx, batch, r.keys) {
		if err != nil {
			return nil, err
		}
		key, name := member.Capture.DeviceKey, member.Device.Site
		if regions[name] == nil {
			regions[name] = &taskRegion{ids: map[string]string{}}
		}
		g := regions[name]
		sw, err := r.verifiedSwitch(ctx, member, key, decoder)
		if errors.Is(err, errReviewGap) {
			g.partial = true
			continue
		}
		if err != nil {
			return nil, err
		}
		if docs.intent != nil {
			_, s := reviewedIdentity(docs.intent, sw)
			if s == nil {
				r.gap(Gap{Code: "intent_identity_conflict", Subject: r.deviceID(key)})
				g.partial = true
				continue
			}
			sw.Name = s.Name
		}
		if _, ok := g.ids[sw.Name]; ok {
			g.partial = true
			g.ids[sw.Name] = ""
			r.gap(Gap{Code: "ambiguous_switch"})
			continue
		}
		g.ids[sw.Name] = r.deviceID(key)
		g.switches = append(g.switches, sw)
	}
	for _, m := range r.members {
		if g := regions[m.device.Site]; g != nil && !allowed[m.key] {
			g.partial = true
		}
	}

	return regions, nil
}

// taskMembers keeps SQLite access serial while the caller decodes the
// preceding switch. Only one verified member can be queued at a time.
// Cancel and join the reader before releasing the enclosing database view.
func taskMembers(ctx context.Context, batch *environment.PinnedBatch, keys []string) iter.Seq2[environment.VerifiedMember, error] {
	return func(yield func(environment.VerifiedMember, error) bool) {
		if len(keys) < taskPipelineThreshold {
			for _, key := range keys {
				m, err := batch.Member(ctx, key)
				if !yield(m, err) || err != nil {
					return
				}
			}
			return
		}
		ctx, cancel := context.WithCancel(ctx)
		items := make(chan environment.VerifiedMember, 1)
		done := make(chan struct{})
		var readErr error
		go func() {
			defer close(done)
			defer close(items)
			for _, key := range keys {
				m, err := batch.Member(ctx, key)
				if err != nil {
					readErr = err
					return
				}
				select {
				case items <- m:
				case <-ctx.Done():
					readErr = ctx.Err()
					return
				}
			}
		}()
		defer func() {
			cancel()
			<-done
		}()
		for m := range items {
			if !yield(m, nil) {
				return
			}
		}
		if readErr != nil {
			yield(environment.VerifiedMember{}, readErr)
		}
	}
}
