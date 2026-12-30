package app

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/netops/v2/batch"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// readCollection is the local CLI replay path. Resolve the roster and its
// intent in one database generation, without consulting today's inventory.
func readCollection(ctx context.Context, layout nboot.Env, profile nboot.Environment, q ReadRequest) (*fleet.Fleet, error) {
	if q.Mode != cache.ModeOffline || q.Intent != nil {
		return nil, op.ErrArguments
	}
	name := layout.EnvironmentName(&profile)
	path, err := environment.Path(layout.DatabaseTarget(profile.Name), name)
	if err != nil {
		return nil, err
	}
	ctx = environment.WithPrivateEnvironment(ctx, name)
	r := reader{path: path, q: InsightRequest{Environment: name, Collection: q.Collection}}
	var out *fleet.Fleet
	var partial bool
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		list, err := loadInventory(ctx, db, q.Collection, 0)
		if err != nil {
			return err
		}
		docs, err := r.references(ctx, db)
		if err != nil {
			return err
		}
		all := authorizedRoster(ctx, list)
		q.Intent = docs.intent
		targets := q.targets(all)
		if len(targets) == 0 {
			return fmt.Errorf("所选批次没有匹配设备或批次不可用")
		}
		ref := environment.CollectionRef{Environment: name, Module: "fabric", ID: q.Collection}
		policy := bootstrap.ObservationPolicy(&profile, cache.ModeOffline)
		rows := make([]batch.Result[fleet.Observation], 0, len(targets))
		for _, d := range targets {
			key := cache.DeviceKey(d, d.Labels["view"])
			m, err := environment.PinnedMemberInView(ctx, db, ref, key)
			if err != nil {
				return err
			}
			if allow := op.DeviceAuthorization(ctx); allow != nil && !allow("fabric", m.Device.Clone()) {
				return op.ErrDenied
			}
			ob, readErr := fleet.ReadObservation(ctx, m.Device, q.Dimensions, StoredMember{m.Member}, nil, policy)
			ob.BatchID = q.Collection
			ob.ObservationIDs = make(map[string]string)
			for i, o := range m.Capture.Outputs {
				ob.ObservationIDs[o.Command] = environment.ObservationID(q.Collection, key, i)
			}
			restoreReceipt(&ob.Freshness, m.Receipt)
			rows = append(rows, batch.Result[fleet.Observation]{Device: m.Device, Value: ob, Err: readErr, State: batch.StateSucceeded})
			partial = partial || readErr != nil
		}
		out = fleet.LiveFleet(ctx, docs.intent, q.Bits, rows, false)
		out.SourceEnvironment = name
		out.ExpectDeclared(all, q.Selector, q.Region, q.Switch)
		if q.SecondRegion != "" {
			out.ExpectDeclared(all, q.Selector, q.SecondRegion, q.Switch)
		}
		partial = partial || incompleteRead(rows) || out.RuntimeSkewed()
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	if partial {
		out.ReadFailed = true
		return out, ErrPartial
	}
	return out, nil
}

func authorizedRoster(ctx context.Context, list []indexedMember) []device.Device {
	allow := op.DeviceAuthorization(ctx)
	all := make([]device.Device, 0, len(list))
	for _, m := range list {
		if allow == nil || allow("fabric", m.device.Clone()) {
			all = append(all, m.device)
		}
	}
	return all
}
