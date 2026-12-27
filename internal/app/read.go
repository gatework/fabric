// Package app composes typed Fabric read workflows shared by CLI and linked operators.
package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/bootstrap"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/netops/v2/batch"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	ndinventory "github.com/gatework/netops/v2/inventory"
)

// ErrPartial is returned alongside usable observations.
var ErrPartial = errors.New("fabric: incomplete device evidence")

// ReadRequest scopes collection before opening a session or loading cached bodies.
type ReadRequest struct {
	Intent         *fabric.Intent
	Mode           cache.Mode
	Selector       device.Selector
	Dimensions     []evidence.Dimension
	Region, Switch string
	Bits           int
	Compare        bool
}

// ReadEnvironment loads only selected members and tracks missing intent members.
func ReadEnvironment(ctx context.Context, layout nboot.Env, profile *nboot.Environment, q ReadRequest) (*inventory.Fleet, error) {
	if profile == nil || profile.Inventory == "" {
		return nil, fmt.Errorf("%w: environment inventory is required", nboot.ErrConfig)
	}
	intent, sel, dims := q.Intent, q.Selector, q.Dimensions
	inv, err := ndinventory.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return nil, err
	}
	region, name := q.Region, q.Switch
	targets := inventory.ScopeInspection(inv.All(), intent, sel, region, name, q.Bits)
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
	f.SourceEnvironment = profile.Name
	f.ExpectDeclared(inv.All(), sel, region, name)
	for _, row := range report.Results {
		if row.State != batch.StateSucceeded {
			return f, ErrPartial
		}
	}
	return f, nil
}
