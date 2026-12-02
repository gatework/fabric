package nxos

import (
	"context"
	"fmt"

	"github.com/gatework/netops/parse"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/plan"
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
				continue
			}
		}
		return fmt.Errorf("%w: unexpected assignment operation %s", plan.ErrUnsafe, op.Ref())
	}
	script, err := RenderConfig(ops)
	if err != nil {
		return err
	}
	content, err := parse.New(ctx, script, configLimits)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	p := configParser{cfg: baseline.Clone()}
	for _, block := range buildTree(content) {
		p.top(block)
	}
	for _, op := range ops {
		if err := op.Holds(p.cfg); err != nil {
			return fmt.Errorf("nxos: assignment render: %w", err)
		}
		if o, ok := op.(plan.PortOp); ok && len(p.cfg.Interfaces[o.Interface].Unsupported) > 0 {
			return fmt.Errorf("%w: unsupported settings on %s", plan.ErrUnsafe, o.Interface)
		}
	}
	return plan.Untouched(baseline, p.cfg, ops)
}
