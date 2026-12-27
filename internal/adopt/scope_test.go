package adopt

import (
	"net/netip"
	"testing"

	"github.com/gatework/fabric"
)

func TestGatewayVoteNeverSynthesizesTuple(t *testing.T) {
	t.Parallel()
	a := adopter{rep: &Report{Region: &fabric.Region{Name: "dc"}}}
	g := netip.MustParsePrefix("192.0.2.1/24")
	h := netip.MustParsePrefix("198.51.100.1/24")
	rows := map[string]observed{
		"a": {vni: 11000, gateway: g, tenant: "blue", acl: "first"},
		"b": {vni: 11000, gateway: g, tenant: "red", acl: "second"},
		"c": {vni: 11000, gateway: h, tenant: "blue", acl: "second"},
		"d": {vni: 11001, gateway: g, tenant: "blue", acl: "second"},
	}
	got := a.network(10, rows)
	if got.Gateway.IsValid() || got.Tenant != "" || len(got.Switches) != 3 || len(a.rep.Conflicts) == 0 {
		t.Fatalf("synthesized unobserved gateway: %+v", got)
	}
}
