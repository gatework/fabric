package netconnector

import (
	"context"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/netops/capture"
	nd "github.com/gatework/netops/device"

	"github.com/gatework/fabric/vendors/nxos"
)

// CollectEnvironment records the verified running configuration in the shared
// archive before collecting the runtime probes enabled by that configuration.
func CollectEnvironment(ctx context.Context, configs *ncboot.Configurations, d nd.Device) (capture.Capture, error) {
	return configs.Collect(ctx, d, func(ctx context.Context, s *connector.Session, text string) (capture.Capture, error) {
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
	})
}
