// Package app composes typed Fabric read workflows shared by CLI and linked operators.
package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/bootstrap"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/netops/v2/batch"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	ndinventory "github.com/gatework/netops/v2/inventory"
)

// ErrPartial is returned alongside usable observations.
var ErrPartial = errors.New("fabric: incomplete device evidence")

// ReadRequest scopes collection before opening a session or loading cached bodies.
type ReadRequest struct {
	Collection     string
	Intent         *fabric.Intent
	Scope          map[netip.Addr]bool
	Mode           cache.Mode
	Selector       device.Selector
	Dimensions     []evidence.Dimension
	Region, Switch string
	SecondRegion   string
	Bits           int
	Compare        bool
}

func (q ReadRequest) targets(all []device.Device) []device.Device {
	list := inventory.ScopeInspection(slices.Clone(all), q.Intent, q.Selector, q.Region, q.Switch, q.Bits)
	if q.SecondRegion != "" && q.Region != "" && q.SecondRegion != q.Region {
		list = append(list, inventory.ScopeInspection(slices.Clone(all), q.Intent, q.Selector, q.SecondRegion, q.Switch, q.Bits)...)
	}
	if q.Scope != nil {
		list = slices.DeleteFunc(list, func(d device.Device) bool { return !q.Scope[d.Mgmt] })
	}
	return list
}

// ReadEnvironment loads only selected members and tracks missing intent members.
func ReadEnvironment(ctx context.Context, layout nboot.Env, profile *nboot.Environment, q ReadRequest) (*inventory.Fleet, error) {
	if profile == nil || profile.Inventory == "" {
		return nil, fmt.Errorf("%w: environment inventory is required", nboot.ErrConfig)
	}
	if q.Collection != "" {
		return readCollection(ctx, layout, *profile, q)
	}
	intent, sel, dims := q.Intent, q.Selector, q.Dimensions
	inv, err := ndinventory.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return nil, err
	}
	region, name := q.Region, q.Switch
	targets := q.targets(inv.All())
	if len(targets) == 0 {
		empty := inventory.LiveFleet(ctx, intent, q.Bits, nil, false)
		empty.ExpectDeclared(inv.All(), sel, region, name)
		if intent != nil {
			for _, r := range intent.Regions {
				for _, s := range r.Switches {
					if empty.Selected(s.Mgmt.Addr) {
						return empty, ErrPartial
					}
				}
			}
		}
		return nil, fmt.Errorf("所选环境没有匹配的 NX-OS 设备")
	}
	// Revalidate the final inventory scope before an online inspection can
	// open a session, including when the caller did its own preview.
	if q.Mode != cache.ModeOffline {
		if err := collection.ValidateTargets(ctx, targets); err != nil {
			return nil, err
		}
	}
	readDevice := bootstrap.EnvironmentReader(ctx, layout, *profile, inv, q.Mode, dims)
	if q.Mode == cache.ModeOffline {
		readDevice, err = StoredFleetReader(ctx, layout, *profile, targets, dims, readDevice)
		if err != nil {
			return nil, err
		}
	}
	report, err := batch.Run(ctx, targets, batch.Options[inventory.Observation]{Task: readDevice})
	if err != nil {
		return nil, err
	}
	f := inventory.LiveFleet(ctx, intent, q.Bits, report.Results, q.Compare)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.SourceEnvironment = profile.Name
	f.ExpectDeclared(inv.All(), sel, region, name)
	if q.SecondRegion != "" {
		f.ExpectDeclared(inv.All(), sel, q.SecondRegion, name)
	}
	if incompleteRead(report.Results) || f.RuntimeSkewed() {
		f.ReadFailed = true
		return f, ErrPartial
	}
	return f, nil
}

// A coordinated read may show every device's latest samples, but must not
// present a mixture of independent publications as a complete assessment.
// Live reads and legacy archives have no environment publication identifier.
func incompleteRead(rows []batch.Result[inventory.Observation]) bool {
	for _, row := range rows {
		if row.State != batch.StateSucceeded || row.Value.BatchID != rows[0].Value.BatchID {
			return true
		}
		f := row.Value.Freshness
		if len(f.Stale) != 0 || f.Failure != "" || inventory.FailedReceipt(f.Receipt) {
			return true
		}
		legacy := len(rows) == 1 && row.Value.BatchID == "" && f.Receipt.Source == cache.SourceStored
		if !legacy && f.Receipt.Identity == cache.IdentityUnavailable {
			return true
		}
	}
	return false
}
