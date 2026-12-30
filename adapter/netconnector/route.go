package netconnector

import (
	"context"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/fabric/vendors/nxos"
)

// CollectRoute verifies the peer on the same session before asking for one
// destination. The request never accepts a raw command, VRF wildcard or CIDR.
func (c *Client) CollectRoute(ctx context.Context, ip, vrf string) (capture.Capture, error, error) {
	var out capture.Capture
	command, err := nxos.IPRouteCommand(ip, vrf)
	if err != nil {
		return out, err, nil
	}
	opErr, closeErr := c.d.Open(ctx, c.dev, func(ctx context.Context, s *connector.Session) error {
		read, config, err := collection.ReadVerifiedCapture(ctx, c.dev, s)
		out = config
		if err != nil {
			return err
		}
		if err := nxos.CheckRouteIdentity(ctx, read.Text, c.dev.Name, c.dev.Mgmt); err != nil {
			return err
		}
		rib, err := ops.RunProbes(ctx, s, c.dev, []ops.ProbeStage{{Commands: []string{command}}})
		out.Outputs = append(out.Outputs, rib.Outputs...)
		return err
	})
	return out, opErr, closeErr
}
