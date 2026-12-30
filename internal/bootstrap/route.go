package bootstrap

import (
	"context"

	ncboot "github.com/gatework/net-connector/bootstrap"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/fabric/adapter/netconnector"
)

// CollectRoute uses the environment's normal credential, timeout and host-key
// policies. Only the explicit local collect command invokes it.
func CollectRoute(ctx context.Context, layout nboot.Env, profile nboot.Environment, d device.Device, ip, vrf string) (capture.Capture, error, error) {
	dial, err := ncboot.FromEnvironment(ctx, layout, profile, credentialSettings(ctx), recordingOption(layout, profile))
	if err != nil {
		return capture.Capture{}, err, nil
	}
	return netconnector.New(dial, d).CollectRoute(ctx, ip, vrf)
}
