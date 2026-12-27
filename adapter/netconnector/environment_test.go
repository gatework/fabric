package netconnector_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/fabric/adapter/netconnector"
	"github.com/gatework/fabric/vendors/nxos"
)

type switchPort struct {
	opens int
}

func (*switchPort) CheckCredentials(context.Context, device.Device) error { return nil }

func (p *switchPort) Open(ctx context.Context, d device.Device, run func(context.Context, ops.Session) error) (error, error) {
	p.opens++
	return run(ctx, &switchSession{host: d.Mgmt}), nil
}

type switchSession struct {
	ops.Session
	host netip.Addr
	read bool
}

func (s *switchSession) ConfigCapture(context.Context) (string, capture.Capture, error) {
	s.read = true
	out := capture.Output{Command: nxos.RunningConfig, RecordedAt: time.Now().UTC(), Raw: "fixture"}
	return out.Raw, capture.Capture{Host: s.host, Outputs: []capture.Output{out}}, nil
}

func (s *switchSession) Collect(_ context.Context, commands []string, _ *budget.Budget) (capture.Capture, error) {
	if !s.read {
		return capture.Capture{}, failure.New(failure.CodeProtocol, "probes before configuration")
	}
	out := capture.Capture{Host: s.host}
	for _, command := range commands {
		out.Outputs = append(out.Outputs, capture.Output{Command: command, RecordedAt: time.Now().UTC()})
	}
	out.Outputs[0].Failure = failure.CodeRejected
	return out, nil
}

func TestCollectEnvironmentKeepsConfigurationAndDependentProbesTogether(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	profile := bootstrap.Environment{Inventory: filepath.Join(root, "devices.yml"), CacheDir: root, ConfigTTL: time.Hour}
	const devices = "devices: [{id: sw1, mgmt: 192.0.2.1, platform: " + nxos.Platform + "}]\n"
	if err := os.WriteFile(profile.Inventory, []byte(devices), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	port := &switchPort{}
	c, err := collection.OpenConfigurations(ctx, bootstrap.Env{Home: root}, profile, port)
	if err != nil {
		t.Fatal(err)
	}
	d := c.Inventory().All()[0]
	out, err := netconnector.CollectEnvironment(ctx, c, d)
	if failure.Primary(err) != failure.CodeRejected || port.opens != 1 {
		t.Fatalf("expected a single session and a probe rejection: opens=%d err=%v", port.opens, err)
	}
	var got, want []string
	for _, o := range out.Outputs {
		got = append(got, o.Command)
	}
	cfg, err := nxos.ParseConfig(ctx, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range nxos.EffectiveProbes(cfg, nil) {
		want = append(want, p.Command)
	}
	if !slices.Equal(got, want) || len(want) >= len(nxos.Probes()) {
		t.Fatalf("unexpected configuration-dependent probes: got %v want %v", got, want)
	}
	obs, err := c.Read(ctx, d, cache.ModeOffline)
	if err != nil || obs.Text != "fixture" || port.opens != 1 {
		t.Fatalf("rejection invalidated configuration: opens=%d err=%v", port.opens, err)
	}
}
