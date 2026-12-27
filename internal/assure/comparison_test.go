package assure

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

func TestCompareRequiresPositiveNewerEvidence(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	sample := func(at time.Time, up bool, source cache.Source, mutate ...func(*cache.Receipt)) []assess.Observation {
		d := nd.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "cisco_nxos"}
		sw := &device.Switch{Name: "leaf", Mgmt: d.Mgmt, Role: fabric.RoleLeaf}
		sw.State.NVEPeers = []device.NVEPeer{{Peer: "192.0.2.2", Up: up}}
		dim := cache.DimensionReceipt{Dimension: device.DimNVEPeers, Identity: cache.IdentityMatched, Status: evidence.StatusComplete, Source: source, ObservedAt: at}
		f := &fleet.Fleet{Switches: []*device.Switch{sw}, Freshness: []cache.Freshness{{Device: d, Receipt: &cache.Receipt{Device: d, Dimensions: []cache.DimensionReceipt{dim}}}}}
		for _, fn := range mutate {
			fn(f.Freshness[0].Receipt)
		}
		a := assess.Assessment{Rules: []assess.RuleOutcome{{Rule: check.RuleNVEPeerDown, State: assess.RuleRan}}}
		if !up {
			a.Findings = []assess.Finding{{Rule: check.RuleNVEPeerDown, Subject: assess.NewSubject("nve_peer", "192.0.2.2"), Severity: assess.SeverityCritical}}
		}
		return observations(f, map[string]assess.Assessment{d.Mgmt.String(): a}, "policy")
	}
	before := sample(now, false, cache.SourceStored)
	for _, tt := range []struct {
		name, want string
		after      []assess.Observation
	}{
		{"missing object", "incomparable", nil},
		{"not newer", "incomparable", sample(now, true, cache.SourceStored)},
		{"fallback", "incomparable", sample(now.Add(time.Second), true, cache.SourceFallback)},
		{"failed receipt", "incomparable", sample(now.Add(time.Second), true, cache.SourceStored, func(r *cache.Receipt) { r.Failure = "timeout" })},
		{"fallback receipt", "incomparable", sample(now.Add(time.Second), true, cache.SourceStored, func(r *cache.Receipt) { r.Source = cache.SourceFallback })},
		{"unknown identity", "incomparable", sample(now.Add(time.Second), true, cache.SourceStored, func(r *cache.Receipt) { r.Identity = cache.IdentityUnavailable })},
		{"different device", "incomparable", sample(now.Add(time.Second), true, cache.SourceCollected, func(r *cache.Receipt) { r.Device.ID = "replacement" })},
		{"different view", "incomparable", sample(now.Add(time.Second), true, cache.SourceCollected, func(r *cache.Receipt) { r.Device.Labels = map[string]string{"view": "other"} })},
		{"still down", "persistent", sample(now.Add(time.Second), false, cache.SourceCollected)},
		{"positive", "resolved", sample(now.Add(time.Second), true, cache.SourceCollected)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := assess.Compare(before, tt.after)
			if len(got) != 1 || got[0].State != tt.want {
				t.Fatalf("comparison %+v", got)
			}
		})
	}
}
