package app

import (
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/maintenance"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
)

// MaintenanceImpact keeps the sampled topology verdict separate from today's
// readiness. Existing consumers of verdict_code always see the safer verdict.
type MaintenanceImpact struct {
	maintenance.Report
	Sampled      maintenance.Verdict `json:"sampled_verdict"`
	SampledCode  string              `json:"sampled_verdict_code"`
	CurrentCode  string              `json:"current_verdict_code"`
	AssessedAt   time.Time           `json:"assessed_at"`
	ObservedFrom time.Time           `json:"observed_from,omitzero"`
	ObservedTo   time.Time           `json:"observed_to,omitzero"`
	TimeGaps     []string            `json:"time_gaps"`
}

// CurrentMaintenance evaluates existing, region-local command observations.
// Publication, replay and import times do not renew a maintenance window.
func CurrentMaintenance(f *fleet.Fleet, name string, now time.Time) (MaintenanceImpact, error) {
	rep, err := assure.Maintenance(f, name)
	if err != nil {
		return MaintenanceImpact{}, err
	}
	return assessMaintenanceTime(f, rep, now), nil
}

func maintenanceVerdict(sampled maintenance.Verdict, gap bool) maintenance.Verdict {
	if gap && sampled == maintenance.VerdictReady {
		return maintenance.VerdictUnknown
	}
	return sampled
}

func maintenanceStale(at, now time.Time) bool {
	return at.IsZero() || at.After(now) || now.Sub(at) > riskMaxAge
}

func assessMaintenanceTime(f *fleet.Fleet, rep maintenance.Report, now time.Time) MaintenanceImpact {
	out := MaintenanceImpact{Report: rep, Sampled: rep.Verdict, SampledCode: rep.Verdict.Code(), AssessedAt: now.UTC(), TimeGaps: []string{}}
	receipts := make(map[netip.Addr]*cache.Receipt, len(f.Freshness))
	for _, meta := range f.Freshness {
		receipts[meta.Device.Mgmt] = meta.Receipt
	}
	var window fleet.RuntimeWindow
	members := f.Members(rep.Region)
	if len(members) == 0 {
		out.addTimeGap("maintenance_evidence_missing")
	}
	if f.Intent != nil {
		if region, ok := f.Intent.Region(rep.Region); !ok || len(region.Switches) != len(members) {
			out.addTimeGap("complete_region_required")
		}
	}
	for _, sw := range members {
		rec := receipts[sw.Mgmt]
		if rec == nil || rec.IdentityConflict() {
			out.addTimeGap("maintenance_evidence_missing")
			continue
		}
		out.observe(sw, rec, &window)
	}
	if window.Skewed() {
		out.addTimeGap("runtime_clock_skew")
	}
	out.Verdict = maintenanceVerdict(rep.Verdict, len(out.TimeGaps) != 0)
	out.VerdictCode = out.Verdict.Code()
	out.CurrentCode = out.VerdictCode
	return out
}

func (r *MaintenanceImpact) observe(sw *device.Switch, rec *cache.Receipt, window *fleet.RuntimeWindow) {
	for _, dim := range MaintenanceDimensions() {
		idx := slices.IndexFunc(rec.Dimensions, func(d cache.DimensionReceipt) bool { return d.Dimension == dim })
		if idx < 0 || len(rec.Dimensions[idx].Commands) == 0 {
			if !sw.Configured() || !nxos.Absent(sw.Config, dim) {
				r.addTimeGap("maintenance_evidence_missing")
			}
			continue
		}
		d := rec.Dimensions[idx]
		if !d.Status.Complete() || d.HasFallback() {
			r.addTimeGap("maintenance_evidence_missing")
		}
		for _, c := range d.Commands {
			if c.Failure != "" || c.ObservedAt.IsZero() {
				r.addTimeGap("maintenance_evidence_missing")
				continue
			}
			at := c.ObservedAt.UTC()
			if dim != device.DimConfig {
				window.Add(at)
			}
			if r.ObservedFrom.IsZero() || at.Before(r.ObservedFrom) {
				r.ObservedFrom = at
			}
			if at.After(r.ObservedTo) {
				r.ObservedTo = at
			}
			if maintenanceStale(at, r.AssessedAt) {
				r.addTimeGap("maintenance_evidence_stale")
			}
		}
	}
}

func (r *MaintenanceImpact) addTimeGap(code string) {
	if !slices.Contains(r.TimeGaps, code) {
		r.TimeGaps = append(r.TimeGaps, code)
	}
}
