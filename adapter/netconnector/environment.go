package netconnector

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/fabric/adapter/snapshot"
	nboot "github.com/gatework/netops/bootstrap"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"

	fd "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

// CollectEnvironment records the verified running configuration in the shared
// archive before collecting the runtime probes enabled by that configuration.
func CollectEnvironment(ctx context.Context, configs *ncboot.Configurations, d device.Device) (capture.Capture, error) {
	return configs.Collect(ctx, d, func(ctx context.Context, s *connector.Session, text string) (capture.Capture, error) {
		cfg, err := nxos.ParseConfig(ctx, text)
		if err != nil {
			return capture.Capture{}, err
		}
		var commands []string
		for _, p := range nxos.Probes() {
			if p.Dimension != fd.DimConfig && !nxos.Absent(cfg, p.Dimension) {
				commands = append(commands, p.Command)
			}
		}
		c, err := s.Collect(ctx, commands)
		for _, o := range c.Failures() {
			err = errors.Join(err, failure.New(o.Failure, "fabric: runtime probe"))
		}
		return c, err
	})
}

// Reusable checks every applicable probe against the configuration and runtime TTLs.
func Reusable(ctx context.Context, c capture.Capture, p nboot.Environment) bool {
	config, ok := c.Answer("show running-config")
	if !ok {
		return false
	}
	cfg, err := nxos.ParseConfig(ctx, snapshot.Clean(config.Raw, config.Command, config.Prompt))
	if err != nil {
		return false
	}
	now := time.Now()
	for _, probe := range nxos.Probes() {
		if nxos.Absent(cfg, probe.Dimension) {
			continue
		}
		o, ok := c.Answer(probe.Command)
		ttl := p.RuntimeTTL
		if probe.Dimension == fd.DimConfig {
			ttl = p.ConfigTTL
		}
		age := now.Sub(o.RecordedAt)
		if !ok || age < 0 || age > ttl {
			return false
		}
	}
	return true
}
