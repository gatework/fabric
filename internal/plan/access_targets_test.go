package plan_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
)

func TestReplanPortGuards(t *testing.T) {
	t.Parallel()
	sw := &fabric.Switch{Name: "OOB", Role: fabric.RoleOOB}
	a := &fabric.Attachment{Switch: sw.Name, Kind: fabric.AttachPortChannel, PortChannel: 7, Mode: new(fabric.PortAccess),
		Networks: []fabric.VLAN{100}, Members: map[string][]string{sw.Name: {"Ethernet1/1", "Ethernet1/2"}},
		Access: &fabric.AccessPolicy{ExpectedMACs: map[string]map[string]string{sw.Name: {"Ethernet1/2": "5254.0000.0001"}}}}
	r := &fabric.Region{Switches: []*fabric.Switch{sw}, Attachments: []*fabric.Attachment{a}}
	cfg := device.NewConfig()
	cfg.Features["lacp"] = true
	cfg.VLANs[100] = device.VLAN{}
	for _, m := range a.Members[sw.Name] {
		cfg.Interfaces[m] = device.Interface{Name: m, Kind: device.KindEthernet}
	}
	d := plan.Compile(r, sw)
	ops := plan.Diff(d, cfg, plan.Options{})
	got, err := plan.AccessTargets(r, sw, cfg, ops)
	if err != nil || len(got) != 2 {
		t.Fatalf("new bundle guard %v, %v", got, err)
	}
	wired, err := plan.Simulate(cfg, ops)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.CheckAccessBundle(r, sw, a, wired); err != nil {
		t.Fatal(err)
	}
	if _, err := plan.AccessTargets(r, sw, wired, []plan.Op{plan.FeatureOp{Name: "lacp", Enable: false}}); !errors.Is(err, plan.ErrPrerequisite) {
		t.Fatalf("disabled LACP on a conforming bundle: %v", err)
	}
	wrongMode := wired.Clone()
	member := wrongMode.Interfaces["Ethernet1/1"]
	member.ChannelMode = "on"
	wrongMode.Interfaces[member.Name] = member
	if err := plan.CheckAccessBundle(r, sw, a, wrongMode); !errors.Is(err, plan.ErrUnsafe) {
		t.Fatalf("static member on LACP peer: %v", err)
	}
	extra := wired.Clone()
	extra.Interfaces["Ethernet1/9"] = device.Interface{ChannelGroup: 7}
	if err := plan.CheckAccessBundle(r, sw, a, extra); !errors.Is(err, plan.ErrUnsafe) {
		t.Fatalf("foreign member on unchanged peer: %v", err)
	}
	wired.Interfaces["Ethernet1/2"] = cfg.Interfaces["Ethernet1/2"]
	repair := plan.Diff(d, wired, plan.Options{})
	got, err = plan.AccessTargets(r, sw, wired, repair)
	if err != nil || len(got) != 1 {
		t.Fatalf("missing member guard %v, %v", got, err)
	}
	js, err := json.Marshal(got[0])
	if err != nil || string(js) != `{"port":"Ethernet1/2","expected_mac":"5254.0000.0001"}` {
		t.Errorf("guard envelope %s %v", js, err)
	}
	t.Run("occupied group", func(t *testing.T) {
		t.Parallel()
		c := wired.Clone()
		c.Interfaces["Ethernet1/9"] = device.Interface{ChannelGroup: 7}
		if _, err := plan.AccessTargets(r, sw, c, repair); !errors.Is(err, plan.ErrUnsafe) {
			t.Errorf("foreign member %v", err)
		}
	})
	t.Run("changed bundle", func(t *testing.T) {
		t.Parallel()
		c := wired.Clone()
		i := c.Interfaces["port-channel7"]
		i.AccessVLAN = 200
		c.Interfaces[i.Name] = i
		if _, err := plan.AccessTargets(r, sw, c, plan.Diff(d, c, plan.Options{})); !errors.Is(err, plan.ErrUnsafe) {
			t.Errorf("changed Po %v", err)
		}
	})
	t.Run("unready lacp", func(t *testing.T) {
		t.Parallel()
		c := wired.Clone()
		delete(c.Features, "lacp")
		if _, err := plan.AccessTargets(r, sw, c, repair); !errors.Is(err, plan.ErrPrerequisite) {
			t.Errorf("missing LACP %v", err)
		}
	})
	t.Run("prune required vlan", func(t *testing.T) {
		t.Parallel()
		if _, err := plan.AccessTargets(r, sw, wired, []plan.Op{plan.VLANOp{VLAN: 100}}); !errors.Is(err, plan.ErrUnsafe) {
			t.Errorf("prune required VLAN %v", err)
		}
	})
}
