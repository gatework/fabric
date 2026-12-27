package observation

import (
	"context"
	"errors"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/capacity"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/vendors/nxos"
)

// Platform identifies the supported device profile.
const Platform = nxos.Platform

// Probe returns the required read command. No command is needed when the
// configuration proves the corresponding feature absent.
func Probe(sw *device.Switch, dim evidence.Dimension) (string, error) {
	if sw == nil {
		return "", errors.New("observation: switch is required")
	}
	if sw.Configured() && nxos.Absent(sw.Config, dim) {
		return "", nil
	}
	return (nxos.Profile{}).Command(dim)
}

// Record adds a single response to the observation under construction.
func Record(ctx context.Context, sw *device.Switch, dim evidence.Dimension, raw string) error {
	command, err := Probe(sw, dim)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if command == "" {
		nxos.Observe(ctx, sw, dim, "")
		return nil
	}
	nxos.Observe(ctx, sw, dim, nxos.Text(ctx, capture.Output{Command: command, Raw: raw}))
	if dim == device.DimConfig && sw.Has(dim) && (sw.Config == nil || sw.Config.Hostname == "") {
		sw.Coverage = sw.Coverage.With(dim, evidence.StatusFailed)
		if sw.Issues == nil {
			sw.Issues = make(map[evidence.Dimension][]evidence.Issue)
		}
		sw.Issues[dim] = append(sw.Issues[dim], evidence.Issue{Code: nxos.IssueConfigMalformed})
	}
	return ctx.Err()
}

// Report separates per-fabric findings from switch findings.
type Report struct {
	Fabrics  map[string]assess.Assessment `json:"fabrics"`
	Switches map[string]assess.Assessment `json:"switches"`
}

// Assess evaluates only the dimensions available on the supplied switches.
func Assess(ctx context.Context, name string, switches []*device.Switch) (Report, error) {
	a, err := check.NewAssessor(assess.Policy{}, nxos.Profile{})
	if err != nil {
		return Report{}, err
	}
	r, err := a.Run(ctx, []*check.Fabric{{Name: name, Switches: switches}})
	return Report{Fabrics: r.Fabrics, Switches: r.Switches}, err
}

// Usage reports one measured resource, with a negative total for unknown capacity.
type Usage capacity.Usage

// Capacity returns the applicable resource counters with complete evidence.
func Capacity(sw *device.Switch) []Usage {
	if sw == nil || !sw.Configured() {
		return nil
	}
	scale := capacity.Compute("", nil, []*device.Switch{sw}, capacity.Limits{}).Switches[0]
	out := []Usage{Usage(scale.VLANs), Usage(scale.PortChannels)}
	if sw.Has(device.DimInterfaces) {
		out = append(out, Usage(scale.Ports))
	}
	for _, u := range []capacity.Usage{scale.MACs, scale.NVEPeers} {
		if u.Used >= 0 {
			out = append(out, Usage(u))
		}
	}
	return out
}

// Findings returns fabric and switch findings in stable order.
func (r Report) Findings() []assess.Finding {
	return check.Report{Fabrics: r.Fabrics, Switches: r.Switches}.Findings()
}

// Incomplete reports a rule without sufficient evidence or a failed check.
func (r Report) Incomplete() bool {
	return check.Report{Fabrics: r.Fabrics, Switches: r.Switches}.Incomplete()
}

// AssessMembers checks the observations against the expected regional roster.
// Missing members inhibit only the regional rules that depend on their roles.
// Their per-device assessment also lists the unavailable dimensions.
func AssessMembers(ctx context.Context, region string, expected []device.Identity, switches []*device.Switch) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	f := &check.Fabric{Name: region, Switches: switches}
	if region == "" {
		return Report{}, errors.New("observation: a region is required")
	}
	missing := make(map[string]device.Identity, len(expected))
	names := make(map[string]bool)
	for _, id := range expected {
		key := id.Mgmt.Unmap().String()
		if !id.Mgmt.IsGlobalUnicast() || id.Region != region || missing[key].Mgmt.IsValid() || id.Name == "" || names[id.Name] {
			return Report{}, errors.New("observation: missing or duplicate regional identity")
		}
		names[id.Name] = true
		missing[key] = id
	}
	for _, sw := range switches {
		if sw == nil || !sw.Mgmt.IsValid() {
			return Report{}, errors.New("observation: missing switch")
		}
		key := sw.Mgmt.Unmap().String()
		id, ok := missing[key]
		if !ok || sw.Region != region || sw.Name != id.Name || sw.Role != id.Role {
			return Report{}, errors.New("observation: duplicate or unexpected regional switch")
		}
		delete(missing, key)
	}
	for _, id := range missing {
		f.UnobservedRoles = append(f.UnobservedRoles, id.Role)
	}
	a, err := check.NewAssessor(assess.Policy{}, nxos.Profile{})
	if err != nil {
		return Report{}, err
	}
	rep, err := a.Run(ctx, []*check.Fabric{f})
	if err != nil {
		return Report{}, err
	}
	for _, id := range missing {
		rep.Switches[id.Key()], err = a.Switch(ctx, &device.Switch{Identity: id})
		if err != nil {
			return Report{}, err
		}
	}
	return Report{Fabrics: rep.Fabrics, Switches: rep.Switches}, nil
}
