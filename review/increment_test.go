package review_test

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/change"
	nd "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/fabric/review"
)

func leaf(t *testing.T, text string, last byte) *device.Switch {
	t.Helper()
	addr := netip.AddrFrom4([4]byte{198, 51, 100, 10 + last})
	text = strings.Replace(text, "198.51.100.11/24", addr.String()+"/24", 1)
	sw := &device.Switch{Identity: device.Identity{Mgmt: addr, Role: fabric.RoleLeaf}}
	if err := observation.Record(t.Context(), sw, device.DimConfig, text); err != nil || !sw.Configured() {
		t.Fatalf("fixture: %v / %v", err, sw.Issues)
	}
	sw.Name = sw.Config.Hostname
	return sw
}

func TestBoundIncrement(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../vendors/nxos/testdata/leaf.cfg")
	if err != nil {
		t.Fatal(err)
	}
	src := leaf(t, string(raw), 1)
	source, err := review.NewSource(src, 10100)
	if err != nil {
		t.Fatal(err)
	}
	complete := strings.ReplaceAll(string(raw), src.Name, "LEAF-B")
	after := leaf(t, complete, 2)
	for _, tc := range []struct {
		kind review.Kind
		omit string
	}{
		{review.AddGateway, "  ip address 10.10.100.1/24\n"},
		{review.MapVLAN, "  vn-segment 10100\n"},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			t.Parallel()
			before := leaf(t, strings.Replace(complete, tc.omit, "", 1), 2)
			req := review.Increment{Kind: tc.kind, Source: source, Target: before, Device: nd.Device{ID: "leaf2", Mgmt: before.Mgmt, Name: before.Name, Platform: observation.Platform}, Created: time.Unix(1700000000, 0).UTC()}
			c, err := review.PlanIncrement(t.Context(), req)
			if err != nil || c.Status != review.Ready || c.VLAN != 100 {
				t.Fatalf("candidate %+v %v", c, err)
			}
			body, err := c.Plan.Encode()
			if err != nil {
				t.Fatal(err)
			}
			id := evidence.DigestOf(body)
			if _, err := review.Decode(append(body, ' '), id); err == nil {
				t.Fatal("accepted changed document")
			}
			p, err := review.Decode(body, id)
			if err != nil {
				t.Fatal(err)
			}
			if err := review.Precheck(t.Context(), p, after.Config); !errors.Is(err, change.ErrDrifted) {
				t.Fatalf("expected drift: %v", err)
			}
			if err := review.Verify(t.Context(), p, before.Config, after.Config); err != nil {
				t.Fatal(err)
			}
			modified := after.Config.Clone()
			delete(modified.VLANs, 101)
			if err := review.Verify(t.Context(), p, before.Config, modified); err == nil {
				t.Fatal("accepted collateral deletion")
			}
			req.Target = after
			if got, err := review.PlanIncrement(t.Context(), req); err != nil || got.Status != review.Unchanged || got.Plan != nil {
				t.Fatalf("second plan: %+v %v", got, err)
			}
			before.Coverage = before.Coverage.With(device.DimConfig, evidence.StatusPartial)
			req.Target = before
			if got, err := review.PlanIncrement(t.Context(), req); err != nil || got.Status != review.Blocked || got.Plan != nil {
				t.Fatalf("partial target: %+v %v", got, err)
			}
		})
	}
}
