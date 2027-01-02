package netconnector

import (
	"context"
	"errors"

	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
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
	out, err := ops.RunProbes(ctx, s, d, []ops.ProbeStage{{Commands: commands}})
	if dims != nil || err == nil || ctx.Err() != nil || !discoveryRejected(s, out, commands, err) {
		return out, err
	}
	// Keep the original rejection and its receipt. The alternative is useful
	// for diagnosis, but must not turn a failed collection into a clean one.
	fallback, next := ops.RunProbes(ctx, s, d, []ops.ProbeStage{{Commands: (nxos.Profile{}).Commands(device.DimCDP)}})
	out.Outputs = append(out.Outputs, fallback.Outputs...)
	return out, errors.Join(err, next)
}

func discoveryRejected(s ops.Session, out capture.Capture, commands []string, err error) bool {
	live, ok := s.(interface{ Healthy() bool })
	if !ok || !live.Healthy() {
		return false
	}
	for _, code := range failure.Classify(err) {
		if code != failure.CodeRejected && code != failure.CodeUnsupported {
			return false
		}
	}
	rejected := false
	for _, cmd := range commands {
		o, ok := out.Output(cmd)
		if !ok || o.Identity != cache.IdentityMatched {
			return false
		}
		if o.OK() {
			continue
		}
		dim, _ := nxos.Dimension(cmd)
		if dim != device.DimLLDP || o.Failure != failure.CodeRejected && o.Failure != failure.CodeUnsupported {
			return false
		}
		rejected = true
	}
	return rejected
}
