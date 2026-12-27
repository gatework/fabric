package netconnector

import (
	"context"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/fabric/vendors/nxos"
)

// CollectEnvironment records the verified running configuration and collects
// the runtime probes enabled by that configuration on the same session.
func CollectEnvironment(ctx context.Context, configs *collection.Configurations, d nd.Device) (capture.Capture, error) {
	return configs.Collect(ctx, d, func(ctx context.Context, s ops.Session, text string) (capture.Capture, error) {
		return collectRuntime(ctx, s, d, text, nil)
	})
}

// collectRuntime skips the configuration probe already verified on this session.
func collectRuntime(ctx context.Context, s ops.Session, d nd.Device, text string, dims []evidence.Dimension) (capture.Capture, error) {
	cfg, err := nxos.ParseConfig(ctx, text)
	if err != nil {
		return capture.Capture{}, err
	}
	var commands []string
	for _, p := range nxos.EffectiveProbes(cfg, dims)[1:] {
		commands = append(commands, p.Command)
	}
	if len(commands) == 0 {
		return capture.Capture{}, nil
	}
	return ops.RunProbes(ctx, s, d, []ops.ProbeStage{{Commands: commands}})
}
