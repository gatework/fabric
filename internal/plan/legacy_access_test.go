package plan_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
)

func TestLegacyAssignmentsRequirePhysicalEvidence(t *testing.T) {
	t.Parallel()
	sw := &fabric.Switch{Name: "OOB", Role: fabric.RoleOOB}
	a := &fabric.Attachment{Switch: sw.Name, Interface: "Eth1/8", Profile: "APP"}
	b := &fabric.Attachment{Switch: sw.Name, Kind: fabric.AttachVPC, PortChannel: 42, Profile: "APP",
		Members: map[string][]string{sw.Name: {"Eth1/2"}, "other": {"Eth1/5"}}}
	r := &fabric.Region{Switches: []*fabric.Switch{sw}, Attachments: []*fabric.Attachment{a, b},
		PortProfiles: []*fabric.PortProfile{{Name: "APP", Mode: fabric.PortAccess, Networks: []fabric.VLAN{100}}}}
	cfg := device.NewConfig()
	cfg.VLANs[100] = device.VLAN{}
	for _, name := range []string{"Ethernet1/8", "Ethernet1/2"} {
		cfg.Interfaces[name] = device.Interface{Name: name, Kind: device.KindEthernet}
	}
	d := plan.Compile(r, sw)
	ops := plan.Diff(d, cfg, plan.Options{})
	got, err := plan.AccessTargets(r, sw, cfg, ops)
	if err != nil || !slices.Equal(got, []plan.AccessTarget{{Port: "Ethernet1/2"}, {Port: "Ethernet1/8"}}) {
		t.Fatalf("missing idle checks on legacy assignment %v, %v", got, err)
	}
	wired, err := plan.Simulate(cfg, ops)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.CheckAccessBundle(r, sw, b, wired); err != nil {
		t.Fatal(err)
	}
	if got, err := plan.AccessTargets(r, sw, wired, []plan.Op{plan.FeatureOp{Name: "bgp", Enable: true}}); err != nil || len(got) > 0 {
		t.Fatalf("untouched existing bundle checked as newly assigned: %v, %v", got, err)
	}
	if _, err := plan.AccessTargets(r, sw, wired, []plan.Op{plan.VLANOp{VLAN: 100}}); !errors.Is(err, plan.ErrUnsafe) {
		t.Fatalf("profile VLAN deletion accepted: %v", err)
	}
	wired.Interfaces["Ethernet1/7"] = device.Interface{Kind: device.KindEthernet, ChannelGroup: 42}
	if err := plan.CheckAccessBundle(r, sw, b, wired); !errors.Is(err, plan.ErrUnsafe) {
		t.Fatalf("unknown member not refused on legacy peer: %v", err)
	}
}

func TestLegacyTrunkGrowthDoesNotAssignPhysicalPorts(t *testing.T) {
	t.Parallel()
	sw := &fabric.Switch{Name: "OOB", Role: fabric.RoleOOB}
	cfg := device.NewConfig()
	cfg.Features["lacp"] = true
	for _, id := range []fabric.VLAN{100, 101, 102} {
		cfg.VLANs[id] = device.VLAN{}
	}
	profile := &fabric.PortProfile{Name: "APP", Mode: fabric.PortTrunk, Networks: []fabric.VLAN{100, 101}}
	r := &fabric.Region{Switches: []*fabric.Switch{sw}, PortProfiles: []*fabric.PortProfile{profile}}
	for _, name := range []string{"port-channel10", "Ethernet1/8", "Ethernet1/2", "port-channel42"} {
		_, kind := device.CanonicalInterface(name)
		i := device.Interface{Name: name, Kind: kind, Layer2: true, Admin: device.AdminUp,
			Mode: fabric.PortTrunk, TrunkAllowed: new(set.New(set.Range[uint16]{Min: 100, Max: 100}))}
		switch name {
		case "Ethernet1/2":
			i.ChannelGroup, i.ChannelMode = 42, "active"
		case "port-channel42":
			r.Attachments = append(r.Attachments, &fabric.Attachment{Switch: sw.Name, Kind: fabric.AttachPortChannel,
				PortChannel: 42, Members: map[string][]string{sw.Name: {"Ethernet1/2"}}, Profile: profile.Name})
		default:
			r.Attachments = append(r.Attachments, &fabric.Attachment{Switch: sw.Name, Interface: name, Profile: profile.Name})
		}
		cfg.Interfaces[name] = i
	}
	d := plan.Compile(r, sw)
	ops := plan.Diff(d, cfg, plan.Options{})
	got, err := plan.AccessTargets(r, sw, cfg, ops)
	if len(ops) != 4 || err != nil || len(got) > 0 {
		t.Fatalf("trunk growth required reassigning an endpoint: %v, %v, %s", got, err, refs(ops))
	}
	i := cfg.Interfaces["Ethernet1/8"]
	i.Admin = device.AdminDown
	cfg.Interfaces[i.Name] = i
	got, err = plan.AccessTargets(r, sw, cfg, plan.Diff(d, cfg, plan.Options{}))
	if err != nil || !slices.Equal(got, []plan.AccessTarget{{Port: i.Name}}) {
		t.Fatalf("administrative change skipped physical recheck: %v, %v", got, err)
	}
	p := cfg.Interfaces["port-channel10"]
	p.PeerLink = true
	cfg.Interfaces[p.Name] = p
	if _, err := plan.AccessTargets(r, sw, cfg, plan.Diff(d, cfg, plan.Options{})); !errors.Is(err, plan.ErrUnsafe) {
		t.Fatalf("implicit peer-link reassignment accepted: %v", err)
	}
}
