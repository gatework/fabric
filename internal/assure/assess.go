package assure

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	inventory "github.com/gatework/fabric/internal/fleet"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/adopt"
	"github.com/gatework/fabric/internal/baseline"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/internal/parallel"
	"github.com/gatework/fabric/vendors/nxos"
)

// CheckRequest selects what a check compares against.
type CheckRequest struct {
	Fleet    *inventory.Fleet
	Baseline *baseline.Profile
	Previous *inventory.Fleet
	Policy   assess.Policy
	Region   string
}

func regionalSwitches(f *inventory.Fleet) map[string][]*device.Switch {
	groups := make(map[string][]*device.Switch)
	for _, sw := range f.Switches {
		groups[sw.Region] = append(groups[sw.Region], sw)
	}
	return groups
}

// Check assesses every region of the fleet.
func Check(ctx context.Context, req CheckRequest) (check.Report, error) {
	a, err := check.NewAssessor(req.Policy, nxos.Profile{})
	if err != nil {
		return check.Report{}, err
	}
	var fabrics []*check.Fabric
	regions := regionalSwitches(req.Fleet)
	if in := req.Fleet.Intent; in != nil {
		for _, r := range in.Regions {
			for _, s := range r.Switches {
				if req.Fleet.Selected(s.Mgmt.Addr) {
					if _, ok := regions[r.Name]; !ok {
						regions[r.Name] = nil
					}
					break
				}
			}
		}
	}
	var prev map[string]*device.Switch
	if req.Previous != nil {
		prev = previousSwitches(req.Previous, req.Fleet)
	}
	for _, name := range slices.Sorted(maps.Keys(regions)) {
		if req.Region != "" && name != req.Region {
			continue
		}
		f := &check.Fabric{Name: name, UnobservedRoles: req.Fleet.UnseenRoles(name), Switches: regions[name], Baseline: req.Baseline, Previous: prev}
		if req.Fleet.Intent != nil {
			f.Intent, _ = req.Fleet.Intent.Region(name)
		}
		fabrics = append(fabrics, f)
	}
	if len(fabrics) == 0 {
		return check.Report{}, fmt.Errorf("workflow: no region %q", req.Region)
	}
	rep, err := assessAll(ctx, a, fabrics)
	if err == nil && req.Previous != nil {
		rep.Transitions, err = compareObservations(ctx, a, req, rep)
	}
	return rep, err
}

// assessAll runs fabric and switch catalogs concurrently; rules are pure,
// so the report equals a sequential run.
func assessAll(ctx context.Context, a *check.Assessor, fabrics []*check.Fabric) (check.Report, error) {
	rep := check.Report{Fabrics: map[string]assess.Assessment{}, Switches: map[string]assess.Assessment{}}
	fres, ferrs := parallel.Map(ctx, 0, fabrics, a.Fabric)
	var switches []*device.Switch
	for i, f := range fabrics {
		rep.Fabrics[f.Name] = fres[i]
		switches = append(switches, f.Switches...)
	}
	sres, serrs := parallel.Map(ctx, 0, switches, a.Switch)
	for i, sw := range switches {
		rep.Switches[sw.Key()] = sres[i]
	}
	return rep, errors.Join(append(ferrs, serrs...)...)
}

// Adopt drafts an intent from the fleet, one region per fleet region.
func Adopt(f *inventory.Fleet) (*fabric.Intent, []adopt.Conflict) {
	in := &fabric.Intent{Schema: fabric.IntentSchema}
	conflicts := []adopt.Conflict{}
	regions := regionalSwitches(f)
	for _, name := range slices.Sorted(maps.Keys(regions)) {
		rep := adopt.Region(name, regions[name])
		in.Regions = append(in.Regions, rep.Region)
		conflicts = append(conflicts, rep.Conflicts...)
	}
	return in, conflicts
}

// DeriveBaseline drafts a baseline from the fleet's majority.
func DeriveBaseline(f *inventory.Fleet) *baseline.Profile {
	var groups []baseline.Group
	regions := regionalSwitches(f)
	for _, name := range slices.Sorted(maps.Keys(regions)) {
		groups = append(groups, baseline.Group{Region: name, Switches: regions[name]})
	}
	return baseline.Derive(groups)
}
