package review_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/internal/review"
)

func TestMissingPeerPreventsPartialRetirement(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	in, err := fabric.DecodeIntent(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, leaf, _ := in.Locate("DC1-LEF01")
	observed := &device.Switch{}
	observed.Mgmt = leaf.Mgmt.Addr
	f := &fleet.Fleet{Intent: in, Switches: []*device.Switch{observed}}
	for _, change := range []provision.Request{
		provision.ReleasePort{Switch: leaf.Name, Interface: "Eth1/20"},
		provision.RemoveNetwork{Region: "dc1", VLAN: 200, Force: true},
	} {
		out, err := review.ProvisionContext(t.Context(), review.ProvisionRequest{Intent: in, Fleet: f, Request: change})
		if out != nil || !errors.Is(err, provision.ErrNotFound) || !strings.Contains(err.Error(), "DC1-LEF02") {
			t.Fatalf("%T with missing peer: %+v, %v", change, out, err)
		}
	}
}
