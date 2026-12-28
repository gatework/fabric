package check

import (
	"fmt"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/capacity"
)

// Capacity rule identifiers.
const (
	// DefaultCapacityPercent is the threshold frozen in operational evaluations.
	DefaultCapacityPercent               = 80
	RulePoolUtilization    assess.RuleID = "fabric.pool_utilization"
	RuleSwitchScale        assess.RuleID = "fabric.switch_scale"
)

func capacityParams() []assess.Param {
	d := capacity.DefaultLimits()
	return []assess.Param{
		assess.Number("percent", DefaultCapacityPercent), assess.Integer("vlans", d.VLANs), assess.Integer("macs", d.MACs),
		assess.Integer("nve_peers", d.NVEPeers), assess.Integer("port_channels", d.PortChannels),
	}
}

func limitsOf(p assess.Params) capacity.Limits {
	return capacity.Limits{
		VLANs: p.Integer("vlans"), MACs: p.Integer("macs"),
		NVEPeers: p.Integer("nve_peers"), PortChannels: p.Integer("port_channels"),
	}
}

func usageText(u capacity.Usage) string {
	text := fmt.Sprintf("%s 已用 %d/%d（%.1f%%）", u.Name, u.Used, u.Total, u.Percent())
	if u.AtLeast(95) {
		text += "，即将耗尽"
	}
	return text
}

func poolRule() assess.Rule[*Fabric] {
	meta := assess.Meta{ID: RulePoolUtilization, Title: "资源池利用率过高", Severity: assess.SeverityMedium,
		Category: assess.CategoryCapacity, Requires: []evidence.Dimension{device.DimConfig}, Params: capacityParams()}
	return assess.Check(meta, func(in assess.Input[*Fabric]) []assess.Finding {
		f := in.Model
		if f.Intent == nil {
			return nil
		}
		percent := in.Params.Number("percent")
		var out []assess.Finding
		for _, u := range capacity.Compute(f.Name, f.Intent, f.Switches, limitsOf(in.Params)).Pools {
			if u.AtLeast(percent) {
				out = append(out, found(fabricSubject(f).Child("pool", u.Name), usageText(u), percent, u.Percent()))
			}
		}
		return out
	})
}

// ScaleEvidence lists each resource's runtime dependencies beyond configuration.
func ScaleEvidence(resource string) []evidence.Dimension {
	switch resource {
	case "ports":
		return []evidence.Dimension{device.DimInterfaces, device.DimMACs, device.DimPortChannels, device.DimCDP}
	case "macs":
		return []evidence.Dimension{device.DimMACs}
	case "nve_peers":
		return []evidence.Dimension{device.DimNVEPeers}
	default:
		return nil
	}
}

// ScaleDimensions is the union needed by a whole-switch capacity request.
// A frozen projection evaluates resources individually, including when a
// partial batch proves the state of only some of them.
func ScaleDimensions() []evidence.Dimension {
	return append([]evidence.Dimension{device.DimConfig, device.DimNVEPeers}, ScaleEvidence("ports")...)
}

func scaleRule() assess.Rule[*device.Switch] {
	meta := assess.Meta{ID: RuleSwitchScale, Title: "单机规模接近上限", Severity: assess.SeverityMedium,
		Category: assess.CategoryCapacity, Requires: ScaleDimensions(), Verify: ScaleDimensions(), Params: capacityParams()}
	return assess.Check(meta, func(in assess.Input[*device.Switch]) []assess.Finding {
		sw := in.Model
		percent := in.Params.Number("percent")
		var out []assess.Finding
		c := capacity.Compute("", nil, []*device.Switch{sw}, limitsOf(in.Params)).Switches[0]
		for _, u := range c.All() {
			if !u.AtLeast(percent) {
				continue
			}
			text := usageText(u)
			if u == c.Ports && sw.Has(device.DimInterfaces) {
				text += fmt.Sprintf("，按已启用与预留合计，链路 up %d，预留 %d，确认空闲 %d，未知 %d", c.PortsUp, c.PortsReserved, c.PortsIdle, c.PortsUnknown)
			}
			out = append(out, found(switchSubject(sw).Child("scale", u.Name), text, percent, u.Percent()))
		}
		return out
	})
}
