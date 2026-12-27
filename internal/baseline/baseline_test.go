package baseline_test

import (
	"errors"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/drift"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/baseline"
	"github.com/gatework/fabric/internal/plan"
)

const profileYAML = `schema: 1
default:
  features: [bgp, lldp]
  settings:
    timezone: UTC 0 0
    line.vty.exec_timeout: "5"
  ntp_servers:
    - {address: 192.0.2.1, vrf: management}
roles:
  leaf:
    settings:
      vpc.fast_convergence: enabled
regions:
  dc2:
    settings:
      timezone: GMT 8 0
    forbidden_features: [pim]
    exclusive_servers: true
`

func TestResolveLayers(t *testing.T) {
	t.Parallel()
	p, err := baseline.Decode([]byte(profileYAML))
	if err != nil {
		t.Fatal(err)
	}
	leaf := p.Resolve("dc2", fabric.RoleLeaf)
	if leaf.Settings[device.SettingTimezone] != "GMT 8 0" || leaf.Settings[device.SettingVPCFastConvergence] != device.Enabled {
		t.Errorf("leaf dc2 = %+v", leaf.Settings)
	}
	spine := p.Resolve("dc1", fabric.RoleSpine)
	if spine.Settings[device.SettingTimezone] != "UTC 0 0" || spine.Settings[device.SettingVPCFastConvergence] != "" {
		t.Errorf("spine dc1 = %+v", spine.Settings)
	}
	if _, err := baseline.Decode([]byte("schema: 1\ndefault:\n  settings:\n    nope: x\n")); err == nil {
		t.Error("unknown setting accepted")
	}
}

func switchConfig() *device.Config {
	c := device.NewConfig()
	c.Features["bgp"] = true
	c.Features["pim"] = true
	c.Management.Timezone = "BeiJing 8 0"
	c.Management.NTP.Servers = []device.NTPServer{{Address: "192.0.2.1", VRF: "default"}, {Address: "192.0.2.9"}}
	c.VPC = &device.VPCDomain{ID: 1}
	return c
}

func TestCheckAndRemediate(t *testing.T) {
	t.Parallel()
	p, _ := baseline.Decode([]byte(profileYAML))
	exp := p.Resolve("dc2", fabric.RoleLeaf)
	cfg := switchConfig()
	devs := baseline.Check(assess.NewSubject("switch", "s1"), exp, cfg)
	paths := map[string]drift.Kind{}
	for _, d := range devs {
		paths[d.Path] = d.Kind
	}
	for path, kind := range map[string]drift.Kind{
		"feature.lldp": drift.KindMissing, "feature.pim": drift.KindUnexpected,
		"timezone": drift.KindMismatch, "line.vty.exec_timeout": drift.KindMissing,
		"vpc.fast_convergence": drift.KindMissing, "ntp_server.192.0.2.1": drift.KindMismatch,
		"ntp_server.192.0.2.9": drift.KindUnexpected,
	} {
		if paths[path] != kind {
			t.Errorf("%s = %q, want %q (all %v)", path, paths[path], kind, paths)
		}
	}
	d := exp.Desired(cfg)
	ops := plan.Diff(d, cfg, plan.Options{})
	after, err := plan.Simulate(cfg, ops)
	if err != nil {
		t.Fatal(err)
	}
	if rest := baseline.Check(assess.NewSubject("switch", "s1"), exp, after); len(rest) != 0 {
		t.Errorf("remediation leaves %v", rest)
	}
}

func TestDeriveMajority(t *testing.T) {
	t.Parallel()
	mk := func(tz string, vpc bool) *device.Switch {
		c := device.NewConfig()
		c.Features["bgp"] = true
		c.Management.Timezone = tz
		if vpc {
			c.VPC = &device.VPCDomain{ID: 1, PeerGateway: true}
		}
		sw := &device.Switch{Role: fabric.RoleLeaf, Config: c}
		sw.Coverage = evidence.Coverage{}.With(device.DimConfig, evidence.StatusComplete)
		return sw
	}
	p := baseline.Derive([]baseline.Group{
		{Region: "a", Switches: []*device.Switch{mk("UTC 0 0", true), mk("UTC 0 0", false), mk("GMT 8 0", true)}},
		{Region: "b", Switches: []*device.Switch{mk("UTC 0 0", false), mk("UTC 0 0", false)}},
	})
	if p.Default.Settings[device.SettingTimezone] != "UTC 0 0" {
		t.Errorf("default = %+v", p.Default.Settings)
	}
	if _, ok := p.Regions["a"].Settings[device.SettingVPCPeerGateway]; !ok {
		t.Errorf("region a vpc option not derived: %+v", p.Regions["a"].Settings)
	}
	if _, ok := p.Default.Settings[device.SettingVPCPeerGateway]; ok {
		t.Error("vpc option promoted although region b has no vpc")
	}
	if got := p.Roles["leaf"].Features; len(got) != 1 || got[0] != "bgp" {
		t.Errorf("leaf features = %v", got)
	}
	body, err := baseline.Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := baseline.Decode(body); err != nil {
		t.Fatalf("round trip: %v\n%s", err, body)
	}
}

func TestRepeatedServersHaveOneVotePerSwitch(t *testing.T) {
	t.Parallel()
	first := &device.Switch{Config: device.NewConfig()}
	first.Coverage = first.Coverage.With(device.DimConfig, evidence.StatusComplete)
	second := *first
	second.Config = device.NewConfig()
	s := device.NTPServer{Address: "192.0.2.1"}
	first.Config.Management.NTP.Servers = []device.NTPServer{s, s}
	groups := []baseline.Group{{Region: "r", Switches: []*device.Switch{first, &second}}}
	if got := baseline.Derive(groups).Default.NTPServers; len(got) != 0 {
		t.Fatalf("one switch supplied a majority: %v", got)
	}
	second.Config.Management.NTP.Servers = []device.NTPServer{s}
	if got := baseline.Derive(groups).Default.NTPServers; len(got) != 1 || got[0] != s {
		t.Fatalf("shared server missing: %v", got)
	}
}

func TestRejectSecondProfile(t *testing.T) {
	t.Parallel()
	if _, err := baseline.Decode([]byte(profileYAML + "\n---\nschema: 1\n")); err == nil {
		t.Fatal("ignored second profile")
	}
}

func TestRejectConflictingProfileLayers(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"default: {features: [bgp]}\nroles: {leaf: {forbidden_features: [bgp]}}",
		"roles: {leaf: {features: [bgp]}}\nregions: {dc1: {forbidden_features: [bgp]}}",
		"regions: {dc1: {roles: {invalid: {features: [lldp]}}}}",
		"default: {ntp_servers: [{address: srv}, {address: srv}]}",
		"default: {logging_servers: [{address: srv}, {address: srv}]}",
	} {
		if _, err := baseline.Decode([]byte("schema: 1\n" + body)); err == nil {
			t.Errorf("accepted conflicting profile %q", body)
		}
	}
}

func TestBaselineCannotOverrideIntent(t *testing.T) {
	t.Parallel()
	for _, x := range []baseline.Expectation{
		{Features: []string{"lacp"}, ForbiddenFeatures: []string{"bgp"}},
		{Features: []string{"lacp"}, Settings: map[device.Setting]string{device.SettingVPCFastConvergence: ""}},
	} {
		d := plan.NewDesired()
		d.Features["bgp"] = true
		d.Settings[device.SettingVPCFastConvergence] = device.Enabled
		if err := x.ApplyTo(d, device.NewConfig()); !errors.Is(err, plan.ErrUnsafe) || !d.Features["bgp"] || d.Features["lacp"] || d.Settings[device.SettingVPCFastConvergence] != device.Enabled {
			t.Errorf("baseline changed or overrode intent: %+v, %v", d, err)
		}
	}
}

func TestExplicitEmptyListsSurviveEncoding(t *testing.T) {
	t.Parallel()
	profile, err := baseline.Decode([]byte("schema: 1\ndefault: {features: [bgp], ntp_servers: [{address: srv}]}\nroles: {leaf: {features: [], ntp_servers: []}}"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := baseline.Encode(profile)
	if err != nil {
		t.Fatal(err)
	}
	again, err := baseline.Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	leaf := again.Resolve("dc", fabric.RoleLeaf)
	spine := again.Resolve("dc", fabric.RoleSpine)
	if len(leaf.Features)+len(leaf.NTPServers) != 0 || len(spine.Features) != 1 || len(spine.NTPServers) != 1 {
		t.Fatalf("lost explicit empty lists: %s", body)
	}
}
