package provision_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/provision"
)

func TestLastPlacementCannotWiden(t *testing.T) {
	t.Parallel()
	for _, tenant := range []bool{false, true} {
		in, _ := setup(t)
		r := in.Regions[0]
		if tenant {
			r.Tenants = append(r.Tenants, &fabric.Tenant{Name: "EDGE", VLAN: 901, L3VNI: 59001, Placement: fabric.PlaceSelected, Switches: []string{"DC1-BDR01"}})
		} else {
			n, _ := r.Network(200)
			n.Switches = []string{"DC1-BDR01"}
		}
		if err := in.Validate(); err != nil {
			t.Fatal(err)
		}
		_, _, err := provision.Apply(in, provision.RemoveSwitch{Name: "DC1-BDR01"}, nil)
		if !errors.Is(err, provision.ErrInUse) {
			t.Fatalf("retired last member: %v", err)
		}
	}
}

func TestOverlappingGatewaysRequireDeclaredIsolation(t *testing.T) {
	t.Parallel()
	in, obs := setup(t)
	r := in.Regions[0]
	r.Tenants = append(r.Tenants, &fabric.Tenant{Name: "BLUE", L3VNI: 59001, VLAN: 901, Placement: fabric.PlaceAll})
	q := provision.AddNetwork{Region: r.Name, VLAN: 1400, VNI: 30400, Tenant: "BLUE", Gateway: netip.MustParsePrefix("10.10.100.1/24")}
	next, _, err := provision.Apply(in, q, obs)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}
	q.Tenant = "PROD"
	if _, _, err := provision.Apply(in, q, obs); !errors.Is(err, provision.ErrConflict) {
		t.Fatalf("same VRF overlap: %v", err)
	}
	q.Tenant = "BLUE"
	q.Gateway = netip.MustParsePrefix("10.0.0.1/24")
	if _, _, err := provision.Apply(in, q, nil); err == nil {
		t.Fatal("overlap with router-id")
	}
	if r.IsolatedVRFs("PROD", "UNKNOWN") || r.IsolatedVRFs("", "BLUE") {
		t.Fatal("unknown scope allowed")
	}
}
