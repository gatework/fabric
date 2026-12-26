package netconnector

import (
	"context"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/collection"
	nd "github.com/gatework/netops/device"
	"github.com/gatework/netops/ops"

	"github.com/gatework/fabric/vendors/nxos"
)

// CollectEnvironment records the verified running configuration and collects
// the runtime probes enabled by that configuration on the same session.
func CollectEnvironment(ctx context.Context, configs *collection.Configurations, d nd.Device) (capture.Capture, error) {
	return configs.Collect(ctx, d, collectRuntime)
}

// collectRuntime skips the configuration probe already verified on this session.
func collectRuntime(ctx context.Context, s ops.Session, text string) (capture.Capture, error) {
	cfg, err := nxos.ParseConfig(ctx, text)
	if err != nil {
		return capture.Capture{}, err
	}
	var commands []string
	for _, p := range nxos.EffectiveProbes(cfg, nil)[1:] {
		commands = append(commands, p.Command)
	}
	if len(commands) == 0 {
		return capture.Capture{}, nil
	}
	return readCommands(ctx, s, commands)
}
