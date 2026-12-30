package assure

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
)

// InspectGateways compares managed addresses by declared network and switch,
// never by the observed VRF or VNI that may itself be wrong. Unmanaged
// gateways are grouped separately; a majority is not a source of intent.
func InspectGateways(region string, intent *fabric.Region, switches []*device.Switch) []Inspection {
	var rows []Inspection
	seen := map[string]bool{}
	managed := map[fabric.VLAN]*fabric.Network{}
	if intent != nil {
		for _, n := range intent.Networks {
			if n.Gateway.IsValid() {
				managed[n.VLAN] = n
			}
		}
	}
	var observed []Inspection
	for _, sw := range switches {
		seen[sw.Name] = true
		base := Inspection{Region: region, Switch: sw.Name, Layer: "gateway"}
		var desired *plan.Desired
		if intent != nil {
			if member, ok := intent.Switch(sw.Name); ok && member.Role.VTEP() {
				desired = plan.Compile(intent, member)
			}
		}
		if !sw.Configured() {
			rows = append(rows, missingGateways(base, desired)...)
			continue
		}
		actual := gatewayStateOf(sw)
		if desired != nil {
			rows = append(rows, actual.managed(base, intent, managed, desired)...)
		}
		exclude := managed
		if desired == nil {
			exclude = nil
		}
		rows = append(rows, actual.observed(base, exclude, &observed)...)
	}
	if intent != nil {
		for _, s := range intent.VTEPs() {
			if !seen[s.Name] {
				base := Inspection{Region: region, Switch: s.Name, Layer: "gateway"}
				rows = append(rows, missingGateways(base, plan.Compile(intent, s))...)
			}
		}
	}
	rows = append(rows, observedGateways(observed)...)
	return sortedInspections(rows)
}

func (s gatewayState) managed(base Inspection, intent *fabric.Region, managed map[fabric.VLAN]*fabric.Network, desired *plan.Desired) []Inspection {
	var rows []Inspection
	for vlan, n := range managed {
		vni, _ := intent.VNIOf(n)
		row := base
		row.VLAN, row.VNI, row.VRF, row.Interface = vlan, vni, n.Tenant, vlan.SVI()
		if want, host := desired.SVIs[vlan]; host {
			rows = append(rows, s.check(row, desired, want)...)
		} else if svi, exists := s.sw.Config.Interfaces[row.Interface]; exists && (svi.Anycast || len(svi.Addresses) > 0) {
			rows = append(rows, row.result("placement", "fail", "extra_gateway", "absent", gatewayDescription(svi)))
		}
	}

	return rows
}

func (s gatewayState) observed(base Inspection, managed map[fabric.VLAN]*fabric.Network, observed *[]Inspection) []Inspection {
	var rows []Inspection
	for _, seg := range s.sw.Config.Segments() {
		if seg.Layer != device.LayerL2 {
			continue
		}
		for _, vlan := range seg.VLANs {
			if managed[vlan] != nil {
				continue
			}
			row := base
			row.VLAN, row.VNI, row.Interface = vlan, seg.VNI, vlan.SVI()
			if svi, ok := s.sw.Config.Interfaces[row.Interface]; ok && (svi.Anycast || len(svi.Addresses) > 0) {
				row.VRF = svi.VRF
				row.Actual = s.describe(svi, seg.VNI)
				rows = append(rows, s.runtime(row)...)
			}
			*observed = append(*observed, row)
		}
	}

	return rows
}

func missingGateways(base Inspection, desired *plan.Desired) []Inspection {
	var missing []Inspection
	if desired != nil {
		for vlan, svi := range desired.SVIs {
			if !svi.Anycast {
				continue
			}
			base.VLAN, base.VNI, base.VRF, base.Interface = vlan, desired.VLANs[vlan].VNI, svi.VRF, vlan.SVI()
			missing = append(missing, base.result("gateway", "unknown", "configuration_unavailable", svi.Address.String(), ""))
		}
	}
	if len(missing) == 0 && desired == nil {
		missing = append(missing, base.result("gateway", "unknown", "configuration_unavailable", "", ""))
	}
	return missing
}

func observedGateways(observed []Inspection) []Inspection {
	// Exclude pure L2 domains. A member without an SVI is only an observation
	// when other members of the same L2 VNI show a gateway.
	values := map[fabric.VNI]string{}
	divergent := map[fabric.VNI]bool{}
	uniqueVRF := map[fabric.VNI]string{}
	for _, row := range observed {
		if row.Actual == "" {
			continue
		}
		if prev, ok := values[row.VNI]; ok && prev != row.Actual {
			divergent[row.VNI] = true
		}
		if prior, ok := uniqueVRF[row.VNI]; !ok {
			uniqueVRF[row.VNI] = row.VRF
		} else if prior != row.VRF {
			uniqueVRF[row.VNI] = ""
		}
		values[row.VNI] = row.Actual
	}
	out := observed[:0]
	for _, row := range observed {
		if values[row.VNI] == "" {
			continue
		}
		why := "no_intent"
		if row.Actual == "" {
			why = "gateway_not_observed"
			row.relatedVRF = uniqueVRF[row.VNI]
		} else if divergent[row.VNI] {
			why = "divergent"
		}
		out = append(out, row.result("gateway", "observed", why, "", row.Actual))
	}
	return out
}

// gatewayState avoids rescanning the complete interface and VNI tables for
// every network. Ambiguous rows remain distinct from an operational match.
type gatewayState struct {
	sw    *device.Switch
	ports map[string][]device.InterfaceStatus
	vnis  map[fabric.VNI][]device.NVEVNI
}

func gatewayStateOf(sw *device.Switch) gatewayState {
	s := gatewayState{sw: sw, ports: map[string][]device.InterfaceStatus{}, vnis: map[fabric.VNI][]device.NVEVNI{}}
	for _, p := range sw.State.Interfaces {
		if name, kind := device.CanonicalInterface(p.Name); kind == device.KindSVI {
			s.ports[name] = append(s.ports[name], p)
		}
	}
	for _, v := range sw.State.NVEVNIs {
		s.vnis[v.VNI] = append(s.vnis[v.VNI], v)
	}
	return s
}

func addresses(keys []netip.Prefix) string {
	items := make([]string, len(keys))
	for i, p := range keys {
		items[i] = p.String()
	}
	slices.Sort(items)
	return strings.Join(items, ",")
}

func gatewayDescription(svi device.Interface) string {
	out := fmt.Sprintf("%s %s anycast=%t", cmp.Or(svi.VRF, "default"), addresses(svi.Addresses), svi.Anycast)
	if len(svi.Secondary) > 0 {
		out += " secondary=" + addresses(svi.Secondary)
	}
	return out
}

func (s gatewayState) describe(svi device.Interface, vni fabric.VNI) string {
	cfg := s.sw.Config
	arp := cfg.NVE != nil && (cfg.NVE.GlobalSuppressARP || cfg.NVE.Members[vni].SuppressARP)
	return fmt.Sprintf("%s MAC=%s L3VNI=%d MTU=%d ARP=%t ACL=%s", gatewayDescription(svi),
		cmp.Or(string(cfg.AnycastGatewayMAC), "-"), cfg.VRFs[svi.VRF].VNI, svi.MTU, arp, cmp.Or(svi.ACLIn, "-"))
}

func (s gatewayState) check(base Inspection, desired *plan.Desired, want plan.SVI) []Inspection {
	var rows []Inspection
	cfg := s.sw.Config
	check := func(key, expected, got string) {
		if expected != got {
			rows = append(rows, base.compare(key, expected, got))
		}
	}
	check("l2_vni", base.VNI.String(), cfg.VLANs[base.VLAN].VNI.String())
	if cfg.VLANs[base.VLAN].Unavailable() {
		check("vlan", "active", "suspended")
	}
	if mac := desired.Settings[device.SettingAnycastGatewayMAC]; mac != "" {
		check("anycast_mac", mac, string(cfg.AnycastGatewayMAC))
	}
	l3 := desired.VRFs[base.VRF].VNI
	if l3 != 0 {
		check("l3_vni", l3.String(), cfg.VRFs[base.VRF].VNI.String())
	}
	nve := cfg.NVE
	if nve == nil || nve.Shutdown {
		check("nve", "active", "absent_or_shutdown")
	} else {
		member, ok := nve.Members[base.VNI]
		if !ok || member.AssociateVRF {
			check("l2_member", "l2", "absent_or_l3")
		}
		if desired.Members[base.VNI].SuppressARP && !nve.GlobalSuppressARP && !member.SuppressARP {
			check("suppress_arp", "true", "false")
		}
		if l3 != 0 && !nve.Members[l3].AssociateVRF {
			check("l3_member", "l3", "absent_or_l2")
		}
	}
	svi, exists := cfg.Interfaces[base.Interface]
	if !exists {
		rows = append(rows, base.result("svi", "fail", "missing_svi", want.Address.String(), ""))
	} else {
		check("vrf", want.VRF, svi.VRF)
		check("addresses", want.Address.String(), addresses(svi.Addresses))
		check("anycast", "true", strconv.FormatBool(svi.Anycast))
		if svi.Admin == device.AdminDown {
			check("admin", "up", "down")
		}
		if want.MTU > 0 {
			check("mtu", strconv.Itoa(want.MTU), strconv.Itoa(svi.MTU))
		}
		if want.ACLIn != "" {
			check("acl_in", want.ACLIn, svi.ACLIn)
		}
		// The intent declares one primary address. Preserve additional
		// addresses for review without calling them unauthorized.
		if len(rows) == 0 {
			rows = append(rows, base.result("gateway", "ok", "", want.Address.String(), s.describe(svi, base.VNI)))
		}
		if len(svi.Secondary) > 0 {
			rows = append(rows, base.result("secondary", "observed", "unmanaged", "", addresses(svi.Secondary)))
		}
	}
	if l3.Valid() {
		rows = append(rows, s.vniState(base, l3, "l3_vni_state", "L3 "+base.VRF))
	}
	return append(rows, s.runtime(base)...)
}

// Retain the originating L2 scope on the row even for a dependent L3 VNI.
// The expected value identifies which routed VNI belongs to this network.
func (s gatewayState) vniState(row Inspection, vni fabric.VNI, item, domain string) Inspection {
	vnis := s.vnis[vni]
	want := vni.String() + " Up " + domain
	switch {
	case !s.sw.Has(device.DimNVEVNIs):
		return row.result(item, "unknown", "vni_unavailable", want, "")
	case len(vnis) == 0:
		return row.result(item, "fail", "missing_vni", want, "")
	case len(vnis) > 1:
		return row.result(item, "fail", "conflicting_rows", want, "")
	}
	v := vnis[0]
	actual := vni.String() + " " + v.State + " " + v.Layer + " " + v.Domain
	switch {
	case !v.Up || v.Unconfigured:
		return row.result(item, "fail", "vni_down", want, actual)
	case v.Layer == "" || v.Domain == "":
		return row.result(item, "unknown", "identity_unknown", want, actual)
	case v.Layer+" "+v.Domain != domain:
		return row.result(item, "fail", "mismatch", want, actual)
	default:
		return row.result(item, "ok", "", want, want)
	}
}

func (s gatewayState) runtime(row Inspection) []Inspection {
	vni := s.vniState(row, row.VNI, "vni_state", "L2 "+row.VLAN.String())
	ports := s.ports[row.Interface]
	var svi Inspection
	switch {
	case !s.sw.Has(device.DimInterfaces) || len(ports) == 0:
		svi = row.result("svi_state", "unknown", "svi_unavailable", "Up", "")
	case len(ports) > 1:
		svi = row.result("svi_state", "fail", "conflicting_rows", "Up", "")
	case ports[0].Up:
		svi = row.result("svi_state", "ok", "", "Up", "Up")
	default:
		svi = row.result("svi_state", "fail", "svi_down", "Up", ports[0].Status)
	}
	return []Inspection{vni, svi}
}
