package assure

import (
	"cmp"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/evidence"
)

// Inspection is one directed check or an observation with no declared target.
// Its presentation and any field projection belong to the caller.
type Inspection struct {
	Region     string      `json:"region"`
	Switch     string      `json:"switch"`
	Layer      string      `json:"layer"`
	Protocol   string      `json:"protocol,omitempty"`
	Peer       string      `json:"peer,omitempty"`
	Address    string      `json:"address,omitempty"`
	Interface  string      `json:"interface,omitempty"`
	VRF        string      `json:"vrf,omitempty"`
	VNI        fabric.VNI  `json:"vni,omitempty"`
	VLAN       fabric.VLAN `json:"vlan,omitempty"`
	Item       string      `json:"item"`
	Status     string      `json:"status"`
	Reason     string      `json:"reason,omitempty"`
	Expected   string      `json:"expected,omitempty"`
	Actual     string      `json:"actual,omitempty"`
	relatedVRF string      // filter context only, never evidence of a local binding
}

// MatchesVRF keeps a missing gateway in its unique observed VNI context
// without asserting that a VRF was configured on the absent interface.
func (i Inspection) MatchesVRF(vrf string) bool {
	return vrf == "" || i.VRF == vrf || i.VRF == "" && i.relatedVRF == vrf
}

// PeerDimensions includes both ends of the underlay and the overlay.
func PeerDimensions() []evidence.Dimension {
	return []evidence.Dimension{device.DimConfig, device.DimInterfaces, device.DimLLDP, device.DimCDP,
		device.DimOSPF, device.DimBGP, device.DimNVEPeers, device.DimNVEVNIs, device.DimVPC}
}

// GatewayDimensions keeps configuration and operational proof separate.
func GatewayDimensions() []evidence.Dimension {
	return []evidence.Dimension{device.DimConfig, device.DimInterfaces, device.DimNVEVNIs}
}

func (i Inspection) result(item, status, reason, want, got string) Inspection {
	i.Item, i.Status, i.Reason, i.Expected, i.Actual = item, status, reason, want, got
	return i
}

func (i Inspection) compare(item, want, got string) Inspection {
	if want != got {
		return i.result(item, "fail", "mismatch", want, got)
	}
	return i.result(item, "ok", "", want, got)
}

// InspectionRank puts actionable findings before gaps, observations and passes.
func InspectionRank(status, reason string) int {
	switch {
	case status == "fail":
		return 0
	case reason == "divergent" || reason == "gateway_not_observed":
		return 1
	case status == "unknown":
		return 2
	case status == "observed":
		return 3
	default:
		return 4
	}
}

// Prioritize applies a stable ordering across the entire selection.
func Prioritize(rows []Inspection) {
	slices.SortStableFunc(rows, func(a, b Inspection) int {
		return cmp.Compare(InspectionRank(a.Status, a.Reason), InspectionRank(b.Status, b.Reason))
	})
}

func sortedInspections(rows []Inspection) []Inspection {
	slices.SortFunc(rows, func(a, b Inspection) int {
		return cmp.Or(cmp.Compare(InspectionRank(a.Status, ""), InspectionRank(b.Status, "")), cmp.Compare(a.Region, b.Region),
			cmp.Compare(a.Switch, b.Switch), cmp.Compare(a.VNI, b.VNI), cmp.Compare(a.VLAN, b.VLAN),
			cmp.Compare(a.Layer, b.Layer), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Peer, b.Peer),
			cmp.Compare(a.Interface, b.Interface), cmp.Compare(a.Address, b.Address), cmp.Compare(a.VRF, b.VRF),
			cmp.Compare(a.Item, b.Item), cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Expected, b.Expected),
			cmp.Compare(a.Actual, b.Actual))
	})
	return rows
}

// ValidPeerFilter accepts a protocol only in the matching layer.
func ValidPeerFilter(layer, protocol string) bool {
	switch protocol {
	case "":
		return layer == "" || layer == "underlay" || layer == "overlay"
	case "lldp", "cdp", "ospf":
		return layer == "" || layer == "underlay"
	case "bgp", "nve", "vpc":
		return layer == "" || layer == "overlay"
	default:
		return false
	}
}

// SelectedPeerDimensions keeps gaps outside the requested protocol out of the verdict.
func SelectedPeerDimensions(layer, protocol string) []evidence.Dimension {
	if layer == "" && protocol == "" {
		return PeerDimensions()
	}
	dims := []evidence.Dimension{device.DimConfig}
	for _, entry := range []struct {
		layer, protocol string
		dim             evidence.Dimension
	}{
		{"underlay", "lldp", device.DimLLDP}, {"underlay", "lldp", device.DimInterfaces}, {"underlay", "cdp", device.DimCDP}, {"underlay", "cdp", device.DimInterfaces},
		{"underlay", "ospf", device.DimOSPF}, {"overlay", "bgp", device.DimBGP},
		{"overlay", "nve", device.DimNVEPeers}, {"overlay", "nve", device.DimNVEVNIs},
		{"overlay", "vpc", device.DimVPC},
	} {
		if (protocol == "" || entry.protocol == protocol) && (layer == "" || layer == entry.layer) {
			if !slices.Contains(dims, entry.dim) {
				dims = append(dims, entry.dim)
			}
		}
	}
	return dims
}
