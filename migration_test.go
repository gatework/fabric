package fabric_test

import (
	"os"
	"strings"
	"testing"

	"github.com/gatework/fabric"
)

func TestPlacementUpgradePreservesMembers(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	old := strings.NewReplacer("schema: 2", "schema: 1", "placement: all, ", "", "placement: selected, ", "").Replace(string(body))
	if _, err := fabric.DecodeIntent([]byte(old)); err == nil {
		t.Fatal("old document accepted for use")
	}
	in, err := fabric.MigrateIntent([]byte(old))
	if err != nil {
		t.Fatal(err)
	}
	r := in.Regions[0]
	n, _ := r.Network(200)
	if n.Placement != fabric.PlaceSelected || r.Carries(n, r.Switches[3]) || !r.Carries(n, r.Switches[1]) {
		t.Fatalf("bad placement %+v", n)
	}
	if r.Tenants[0].Placement != fabric.PlaceSelected || len(r.Tenants[0].Switches) != 3 {
		t.Fatal("derived tenant membership changed")
	}
	for _, members := range []string{"[]", "null"} {
		if _, err := fabric.MigrateIntent([]byte(strings.Replace(old, "[DC1-LEF01, DC1-LEF02]", members, 1))); err == nil {
			t.Fatal("ambiguous old placement accepted")
		}
	}
	n.Switches = nil
	if in.Validate() == nil || r.Carries(n, r.Switches[1]) {
		t.Fatal("empty selection widened")
	}
	n.Placement = fabric.PlaceNone
	if err := in.Validate(); err != nil || r.Carries(n, r.Switches[1]) {
		t.Fatalf("inactive placement %v", err)
	}
}

func TestServerAccessRespectsNetworkPlacement(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	in, err := fabric.DecodeIntent(body)
	if err != nil {
		t.Fatal(err)
	}
	r := in.Regions[0]
	a := r.Attachments[1]
	a.Interface = "Ethernet1/7"
	a.Access = &fabric.AccessPolicy{}
	a.Networks = []fabric.VLAN{200}
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
	n, _ := r.Network(200)
	n.Placement, n.Switches = fabric.PlaceNone, nil
	for _, native := range []bool{false, true} {
		if native {
			a.Networks = []fabric.VLAN{100}
			a.Access.NativeVLAN = 200
		}
		if err := in.Validate(); err == nil || !strings.Contains(err.Error(), "network 200 is not deployed") {
			t.Fatalf("native=%t missing placement error: %v", native, err)
		}
	}
}
