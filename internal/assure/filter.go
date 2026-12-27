package assure

import (
	"fmt"

	"github.com/gatework/fabric/internal/check"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
)

// FilterCheck keeps the findings about one switch and at or above a
// severity. Rule outcomes stay, so coverage is still reported.
func FilterCheck(rep check.Report, fleet *inventory.Fleet, only, minSeverity string) (check.Report, error) {
	floor := assess.SeverityUnset
	if minSeverity != "" {
		s, err := assess.ParseSeverity(minSeverity)
		if err != nil {
			return rep, fmt.Errorf("--severity %q 无效，可选 critical、high、medium、low、info", minSeverity)
		}
		floor = s
	}
	key := ""
	if only != "" {
		sw, err := fleet.Switch(only)
		if err != nil {
			return rep, fmt.Errorf("%w（可用 Tab 补全交换机名）", err)
		}
		key = sw.Key()
	}
	if floor == assess.SeverityUnset && only == "" {
		return rep, nil
	}
	keep := func(name string, a assess.Assessment, switchLevel bool) assess.Assessment {
		var fs []assess.Finding
		for _, f := range a.Findings {
			if f.Severity < floor {
				continue
			}
			if only != "" && !(switchLevel && name == key) && !Names(f.Subject, only) {
				continue
			}
			fs = append(fs, f)
		}
		a.Findings = fs
		a.Counts = map[assess.Severity]int{}
		for _, f := range fs {
			a.Counts[f.Severity]++
		}
		return a
	}
	out := check.Report{Fabrics: map[string]assess.Assessment{}, Switches: map[string]assess.Assessment{}}
	for name, a := range rep.Fabrics {
		out.Fabrics[name] = keep(name, a, false)
	}
	for name, a := range rep.Switches {
		if only != "" && name != key {
			continue
		}
		out.Switches[name] = keep(name, a, true)
	}
	out.Transitions = filterTransitions(rep.Transitions, fleet, key, floor)
	return out, nil
}

func filterTransitions(rows []assess.Transition, fleet *inventory.Fleet, key string, floor assess.Severity) []assess.Transition {
	var out []assess.Transition
	var identity string
	if key != "" {
		for _, m := range fleet.Freshness {
			if m.Device.Mgmt.String() == key {
				identity = cache.DeviceKey(m.Device, m.Device.Labels["view"])
				break
			}
		}
	}
	for _, t := range rows {
		for _, v := range []*assess.Observation{t.Before, t.After} {
			if v == nil || key != "" && v.DeviceKey != identity {
				continue
			}
			if floor != assess.SeverityUnset {
				severity, err := assess.ParseSeverity(v.Severity)
				if err != nil || severity < floor {
					continue
				}
			}
			out = append(out, t)
			break
		}
	}
	return out
}
