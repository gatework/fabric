package nxos

import (
	"context"
	"fmt"
	"slices"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
)

// VerifyAccessCommands parses the rendered server-port changes against a copy
// of the observed configuration and checks their postconditions and scope.
func VerifyAccessCommands(ctx context.Context, baseline *device.Config, ops []plan.Op) error {
	if baseline == nil {
		return fmt.Errorf("%w: no running configuration", plan.ErrPrerequisite)
	}
	for _, op := range ops {
		switch o := op.(type) {
		case plan.FeatureOp:
			if o.Name == "lacp" && o.Enable {
				continue
			}
		case plan.PortOp:
			if o.Want != nil {
				if len(baseline.Interfaces[o.Interface].Unsupported) > 0 {
					return fmt.Errorf("%w: unsupported settings on %s", plan.ErrUnsafe, o.Interface)
				}
				continue
			}
		}
		return fmt.Errorf("%w: unexpected assignment operation %s", plan.ErrUnsafe, op.Ref())
	}
	return VerifyCommands(ctx, baseline, ops)
}

// VerifyCommands replays the rendered commands on an independent copy of the
// observed configuration, checks each operation and rejects collateral changes.
func VerifyCommands(ctx context.Context, baseline *device.Config, ops []plan.Op) error {
	if baseline == nil {
		return fmt.Errorf("%w: no running configuration", plan.ErrPrerequisite)
	}
	if len(ops) == 0 {
		return ctx.Err()
	}
	script, err := RenderConfig(ops)
	if err != nil {
		return err
	}
	content, err := parse.New(ctx, script, configLimits)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	p := configParser{cfg: baseline.Clone(), replay: true}
	p.parse(content)
	if p.malformed {
		return fmt.Errorf("%w: invalid rendered overlay configuration", ErrMalformed)
	}
	for _, op := range ops {
		if err := op.Holds(p.cfg); err != nil {
			return fmt.Errorf("nxos: rendered commands: %w", err)
		}
	}
	for name, i := range p.cfg.Interfaces {
		for _, family := range i.Unsupported {
			if !slices.Contains(baseline.Interfaces[name].Unsupported, family) {
				return fmt.Errorf("%w: unsupported rendered setting on %s", plan.ErrUnsafe, name)
			}
		}
	}
	return plan.Untouched(baseline, p.cfg, ops)
}
