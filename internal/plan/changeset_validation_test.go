package plan_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
)

func TestChangesetOwnsNestedOperationState(t *testing.T) {
	t.Parallel()
	vrf := &device.BGPVRF{
		Redistribute: map[string]string{"direct": "EXPORT"},
		Neighbors:    map[string]device.BGPPeer{"192.0.2.1": {Families: []string{"ipv4 unicast"}}},
	}
	allowed := new(set.New(set.Range[uint16]{Min: 100, Max: 101}))
	ops := []plan.Op{
		plan.BGPVRFOp{VRF: "PROD", ASN: 65001, Have: vrf},
		plan.PortOp{Interface: "Ethernet1/1", Want: &plan.Port{Mode: fabric.PortTrunk, Allowed: allowed}},
		plan.EVPNOp{VNI: 10100, Want: &device.EVPNVNI{RouteTargets: []string{"both auto"}}},
		plan.ResetOp{Interface: "Ethernet1/2", Saved: device.Interface{Name: "Ethernet1/2", TrunkAllowed: allowed, Unsupported: []string{"speed"}}},
	}
	cs, err := plan.NewChangeset(ops, fakeRenderer{})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := json.Marshal(cs)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range [][]plan.Op{ops, cs.Ops()} {
		for _, op := range view {
			switch o := op.(type) {
			case plan.BGPVRFOp:
				o.Have.Redistribute["direct"] = "OTHER"
				o.Have.Neighbors["192.0.2.1"].Families[0] = "OTHER"
			case plan.PortOp:
				*o.Want.Allowed = set.New(set.Range[uint16]{Min: 300, Max: 300})
			case plan.EVPNOp:
				o.Want.RouteTargets[0] = "OTHER"
			case plan.ResetOp:
				o.Saved.Unsupported[0] = "OTHER"
				*o.Saved.TrunkAllowed = set.New(set.Range[uint16]{Min: 400, Max: 400})
			}
		}
		got, err := json.Marshal(cs)
		if err != nil || !bytes.Equal(got, initial) {
			t.Fatalf("mutating operation view changed the reviewed changeset: %v", err)
		}
	}
}

func TestChangesetRejectsInvalidOperations(t *testing.T) {
	t.Parallel()
	var nilOp *plan.VLANOp
	for _, op := range []plan.Op{
		nil, nilOp, plan.VLANOp{VLAN: 100}, plan.VLANOp{VLAN: 4095, Want: &device.VLAN{}},
		plan.NVEMemberOp{VNI: 10100, Want: &device.NVEMember{}}, plan.FeatureOp{Name: "bad\nfeature"},
		plan.ResetOp{Interface: "Ethernet1/1", Saved: device.Interface{Name: "Ethernet1/2"}},
	} {
		if _, err := plan.NewChangeset([]plan.Op{op}, fakeRenderer{}); !errors.Is(err, plan.ErrUnsafe) {
			t.Errorf("invalid %T: %v", op, err)
		}
	}
	op := plan.FeatureOp{Name: "lacp", Enable: true}
	if _, err := plan.NewChangeset([]plan.Op{op, op}, fakeRenderer{}); err == nil {
		t.Error("duplicate accepted")
	}
	var renderer *fakeRenderer
	if _, err := plan.NewChangeset([]plan.Op{op}, renderer); err == nil {
		t.Error("typed nil renderer accepted")
	}
	const mismatch = `{"ops":[{"kind":"bgp_template","op":{"key":"192.0.2.1","asn":"65001","want":{"remote_as":"65001"}}}]}`
	if _, err := plan.Decoder(fakeRenderer{}).Decode([]byte(mismatch)); !errors.Is(err, plan.ErrUnsafe) {
		t.Fatalf("kind mismatch: %v", err)
	}
}
