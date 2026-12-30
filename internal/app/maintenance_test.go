package app

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/maintenance"
	"github.com/gatework/netops/v2/cache"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

func TestMaintenanceCurrentVerdictUsesCommandTimes(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	const runtimeWindow = 5 * time.Minute
	for _, test := range []struct {
		name      string
		dimension evidence.Dimension
		age       time.Duration
		gap       string
	}{
		{"complete", device.DimConfig, 0, ""},
		{"configuration outside runtime window", device.DimConfig, riskMaxAge, ""},
		{"configuration expired", device.DimConfig, riskMaxAge + 1, "maintenance_evidence_stale"},
		{"future", device.DimMACs, -1, "maintenance_evidence_stale"},
		{"exact window", device.DimMACs, runtimeWindow, ""},
		{"runtime skew", device.DimMACs, runtimeWindow + 1, "runtime_clock_skew"},
		{"no time", device.DimMACs, 0, "maintenance_evidence_missing"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			host := netip.MustParseAddr("192.0.2.1")
			rec := cache.Receipt{}
			for _, dim := range MaintenanceDimensions() {
				at := now
				if dim == test.dimension {
					at = at.Add(-test.age)
					if test.name == "no time" {
						at = time.Time{}
					}
				}
				rec.Dimensions = append(rec.Dimensions, cache.DimensionReceipt{Dimension: dim, Status: evidence.StatusComplete,
					Commands: []cache.CommandReceipt{{ObservedAt: at}}})
			}
			sw := &device.Switch{}
			sw.Mgmt, sw.Region = host, "a"
			f := &fleet.Fleet{
				Switches:  []*device.Switch{sw},
				Freshness: []cache.Freshness{{Device: nd.Device{Mgmt: host}, Receipt: &rec}, {Device: nd.Device{Mgmt: netip.MustParseAddr("192.0.2.2")}}},
			}
			sampled := maintenance.Report{Region: "a", Verdict: maintenance.VerdictReady}
			got := assessMaintenanceTime(f, sampled, now)
			want := "ready"
			if test.gap != "" {
				want = "unknown"
			}
			if got.VerdictCode != want || got.CurrentCode != want || got.SampledCode != "ready" ||
				test.gap != "" && !slices.Contains(got.TimeGaps, test.gap) {
				t.Errorf("verdict=%s, sample=%s, gaps=%v", got.CurrentCode, got.SampledCode, got.TimeGaps)
			}
			sampled.Verdict = maintenance.VerdictBlocked
			if got := assessMaintenanceTime(f, sampled, now); got.CurrentCode != "blocked" {
				t.Fatal("lost sampled blocker")
			}
		})
	}
}
