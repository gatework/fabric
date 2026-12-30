package provision_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/provision"
)

func TestAssignmentRejectsResidualVLANOutsidePlacement(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	sw := cabledSwitch(leafA, 8)
	obs := provision.NewObservation([]*device.Switch{sw})
	n, _ := in.Regions[0].Network(200)
	for _, placement := range []fabric.Placement{fabric.PlaceSelected, fabric.PlaceNone} {
		n.Placement, n.Switches = placement, nil
		if placement == fabric.PlaceSelected {
			n.Switches = []string{leafB}
		}
		for _, extend := range []bool{false, true} {
			sheet := singleAssignment(leafA, "Eth1/8", "200")
			sheet.ExtendNetworks = extend
			if _, _, err := provision.Apply(in, sheet, obs); !errors.Is(err, provision.ErrConflict) {
				t.Errorf("residual VLAN accepted: placement=%s extend=%t err=%v", placement, extend, err)
			}
		}
		native := singleAssignment(leafA, "Eth1/8", "100")
		native.Links[0].Mode, native.Links[0].NativeVLAN = "trunk", 200
		if _, _, err := provision.Apply(in, native, obs); !errors.Is(err, provision.ErrConflict) {
			t.Errorf("native VLAN bypassed %s placement: %v", placement, err)
		}
		open := singleAssignment(leafA, "Eth1/8", "")
		open.Links[0].Mode, open.Links[0].AllVLANs, open.Links[0].ConfirmAll = "trunk", true, true
		if _, _, err := provision.Apply(in, open, obs); !errors.Is(err, provision.ErrConflict) {
			t.Errorf("open trunk bypassed %s placement: %v", placement, err)
		}
	}
	delete(sw.Config.VLANs, 200)
	sheet := singleAssignment(leafA, "Eth1/8", "200")
	sheet.ExtendNetworks = true
	if _, _, err := provision.Apply(in, sheet, obs); !errors.Is(err, provision.ErrConflict) {
		t.Fatalf("extended a suspended network: %v", err)
	}
}

func TestAssignmentRequiresManagedBindingOnly(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	sw := cabledSwitch(leafA, 8)
	obs := provision.NewObservation([]*device.Switch{sw})
	sw.Config.VLANs[400] = device.VLAN{}
	_, result := apply(t, in, singleAssignment(leafA, "Eth1/8", "400"), obs)
	if len(result.Extensions) != 0 {
		t.Fatalf("unexpected adoption: %+v", result.Extensions)
	}
	sheet := singleAssignment(leafA, "Eth1/8", "200")
	sheet.ExtendNetworks = true
	sw.Config.VLANs[200] = device.VLAN{VNI: 10201}
	if _, _, err := provision.Apply(in, sheet, obs); !errors.Is(err, provision.ErrConflict) {
		t.Fatalf("conflicting VNI: %v", err)
	}
	sw.Config.VLANs[200] = device.VLAN{}
	if _, _, err := provision.Apply(in, sheet, obs); !errors.Is(err, provision.ErrNotFound) {
		t.Fatalf("missing managed binding: %v", err)
	}
	sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusPartial)
	if _, _, err := provision.Apply(in, sheet, provision.NewObservation([]*device.Switch{sw})); !errors.Is(err, provision.ErrNotFound) {
		t.Fatalf("incomplete observation: %v", err)
	}
}

func TestVPCExtensionChecksBothLegs(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	n, _ := in.Regions[0].Network(200)
	n.Switches = []string{"DC1-BDR01"}
	a, b := cabledSwitch(leafA, 8), cabledSwitch(leafB, 8)
	a.Config.VPC = &device.VPCDomain{ID: 10, KeepaliveDest: "198.51.100.12", VirtualPeerLink: "10.0.0.12", VirtualPeerLinkSource: "10.0.0.11"}
	b.Config.VPC = &device.VPCDomain{ID: 10, KeepaliveDest: "198.51.100.11", VirtualPeerLink: "10.0.0.11", VirtualPeerLinkSource: "10.0.0.12"}
	delete(a.Config.VLANs, 200)
	obs := provision.NewObservation([]*device.Switch{a, b})
	sheet := provision.AssignmentSheet{ExtendNetworks: true, Links: []provision.AccessLink{{VLANs: "200", Members: []provision.AccessMember{{Switch: leafA, Port: "Eth1/8"}, {Switch: leafB, Port: "Eth1/8"}}}}}
	before := len(in.Regions[0].Attachments)
	if _, err := sheet.Apply(in, obs); !errors.Is(err, provision.ErrConflict) || len(in.Regions[0].Attachments) != before || !slices.Equal(n.Switches, []string{"DC1-BDR01"}) {
		t.Fatalf("vPC extension partially applied: %v, %+v", err, n.Switches)
	}
	delete(b.Config.VLANs, 200)
	out, result := apply(t, in, sheet, obs)
	placed, _ := out.Regions[0].Network(200)
	if len(result.Extensions) != 2 || !slices.Equal(placed.Switches, []string{"DC1-BDR01", leafA, leafB}) {
		t.Fatalf("incomplete vPC placement: %+v %+v", result.Extensions, placed.Switches)
	}
	n.Switches = []string{leafA}
	a.Config.VLANs[200] = device.VLAN{VNI: 10200}
	_, result = apply(t, in, sheet, obs)
	if !slices.Equal(result.Extensions, []provision.Placement{{Switch: leafB, VLAN: 200, VNI: 10200}}) {
		t.Fatalf("expected only the missing leg to be extended: %+v", result.Extensions)
	}
}
