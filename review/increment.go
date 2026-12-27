// Package review prepares and checks bounded, additive leaf changes.
// Callers own authorization, freshness, transport and durable receipts.
package review

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/change"
	netdevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/vendors/nxos"
)

// Kind is an additive repair supported by the offline verifier.
type Kind string

// Supported incremental operations.
const (
	AddGateway Kind = "svi_gateway_add"
	MapVLAN    Kind = "vlan_vni_add"
)

// Disposition classifies a candidate without issuing commands.
type Disposition string

// Candidate dispositions.
const (
	Ready     Disposition = "ready"
	Unchanged Disposition = "unchanged"
	Blocked   Disposition = "blocked"
)

// ErrSource means the standard leaf cannot prove a unique gateway.
var ErrSource = errors.New("review: no unique, complete source gateway")

type source struct {
	ID          string
	Mgmt        netip.Addr
	Region      string
	VNI         fabric.VNI
	VRF         string
	Address     netip.Prefix
	Fingerprint evidence.Digest
	Hostname    string
}

// Source holds values derived from one fully observed standard leaf.
type Source struct{ value source }

// NewSource refuses ambiguous mappings, infrastructure VLANs and multiple addresses.
func NewSource(sw *device.Switch, vni fabric.VNI) (Source, error) {
	if !eligible(sw) || !validScopeName(sw.Region) || !vni.Valid() || !eligibleVNI(sw.Config, vni) {
		return Source{}, ErrSource
	}
	cfg := sw.Config
	ids := vlansForVNI(cfg, vni)
	if len(ids) != 1 || !cfg.HostVLAN(ids[0]) {
		return Source{}, ErrSource
	}
	svi := cfg.Interfaces[ids[0].SVI()]
	addr, ok := svi.Primary()
	if !ok || !addr.Addr().Is4() || !addr.Addr().IsGlobalUnicast() || len(svi.Addresses) != 1 || len(svi.Secondary) != 0 ||
		!validScopeName(svi.VRF) || !svi.Anycast || svi.Admin == device.AdminDown || len(svi.Unsupported) != 0 {
		return Source{}, ErrSource
	}
	return Source{value: source{
		ID: sw.Mgmt.String(), Mgmt: sw.Mgmt, Region: sw.Region, Hostname: cfg.Hostname,
		VNI: vni, VRF: svi.VRF, Address: addr, Fingerprint: plan.Fingerprint(cfg),
	}}, nil
}

func eligibleVNI(cfg *device.Config, vni fabric.VNI) bool {
	if cfg.NVE == nil || cfg.NVE.Shutdown {
		return false
	}
	member, ok := cfg.NVE.Members[vni]
	if !ok || member.AssociateVRF {
		return false
	}
	if _, ok := cfg.EVPN[vni]; !ok {
		return false
	}
	for _, vrf := range cfg.VRFs {
		if vrf.VNI == vni {
			return false
		}
	}
	return true
}

// Increment binds the requested repair to one observed target.
type Increment struct {
	Kind   Kind
	Source Source
	// SourceID is the inventory key of the standard leaf. It defaults to its management address.
	SourceID string
	Target   *device.Switch
	Device   netdevice.Device
	Created  time.Time
}

// Candidate carries a plan only when all offline checks passed.
type Candidate struct {
	Status Disposition
	VLAN   fabric.VLAN
	Reason string
	Plan   *Plan
}

// PlanIncrement never replaces a gateway, renumbers a VLAN or edits ACLs.
func PlanIncrement(ctx context.Context, r Increment) (Candidate, error) {
	if err := ctx.Err(); err != nil {
		return Candidate{}, err
	}
	src := r.Source.value
	if r.SourceID != "" {
		src.ID = r.SourceID
	}
	if !src.valid() {
		return Candidate{}, ErrSource
	}
	if !eligible(r.Target) || !src.allows(r.Device) || r.Target.Region != src.Region ||
		r.Target.Mgmt.Unmap() != r.Device.Mgmt.Unmap() || !r.Target.Config.MatchesIdentity(r.Device.Name, r.Device.Mgmt) {
		return Candidate{Status: Blocked, Reason: "evidence_unavailable"}, nil
	}
	cfg := r.Target.Config
	t := targetChange(cfg, r.Kind, src)
	c := Candidate{Status: t.group, VLAN: t.vlan, Reason: t.reason}
	if t.group != Ready {
		return c, nil
	}
	cs, err := plan.NewChangeset(t.ops, nxos.Renderer{})
	if err != nil {
		return Candidate{}, err
	}
	bound, err := plan.NewPlan(change.Meta{ID: r.Device.ID, Created: r.Created}, r.Device, cfg, cs)
	if err != nil {
		return Candidate{}, err
	}
	c.Plan = &Plan{bound: bound, source: src, kind: r.Kind, vlan: t.vlan}
	if err := Precheck(ctx, c.Plan, cfg); err != nil {
		return Candidate{}, err
	}
	return c, nil
}

func validScopeName(name string) bool {
	return name != "" && strings.TrimSpace(name) == name
}

func (s source) valid() bool {
	return s.ID != "" && s.Mgmt.IsGlobalUnicast() && s.VNI.Valid() && validScopeName(s.Region) && validScopeName(s.VRF) && s.Address.IsValid() &&
		s.Address.Addr().Is4() && s.Address.Addr().IsGlobalUnicast() && s.Hostname != "" && s.Fingerprint.Valid()
}

type targetPlan struct {
	vlan   fabric.VLAN
	group  Disposition
	reason string
	ops    []plan.Op
}

func vlansForVNI(cfg *device.Config, vni fabric.VNI) []fabric.VLAN {
	var found []fabric.VLAN
	for vlan, def := range cfg.VLANs {
		if def.VNI == vni {
			found = append(found, vlan)
		}
	}
	return found
}

// targetChange only adds a missing gateway or maps the VLAN already hosting
// that gateway. It never replaces existing addresses or renumbers a VLAN.
func targetChange(cfg *device.Config, kind Kind, src source) targetPlan {
	if kind == "svi_acl" {
		// The SDK counts ACL entries without representing their rules and
		// dependencies, so an identical ACL cannot be proven.
		return blockedPlan(0, "acl_verification_unsupported")
	}
	vni := src.VNI
	if !vni.Valid() || !eligibleVNI(cfg, vni) {
		return blockedPlan(0, "change_invalid")
	}
	vlans := vlansForVNI(cfg, vni)
	if len(vlans) == 1 && !cfg.HostVLAN(vlans[0]) {
		return blockedPlan(vlans[0], "ineligible")
	}
	if len(vlans) > 1 {
		return blockedPlan(0, "vlan_mapping_ambiguous")
	}
	switch kind {
	case AddGateway:
		if len(vlans) == 0 {
			return blockedPlan(0, "vlan_mapping_missing")
		}
		return gatewayChange(cfg, vlans[0], src)
	case MapVLAN:
		return mappingChange(cfg, vlans, vni, src)
	default:
		return blockedPlan(0, "kind_unsupported")
	}
}

func gatewayChange(cfg *device.Config, vlan fabric.VLAN, src source) targetPlan {
	svi, ok := cfg.Interfaces[vlan.SVI()]
	if !ok {
		return blockedPlan(vlan, "svi_missing")
	}
	if reason := gatewayContext(svi, src); reason != "" {
		return blockedPlan(vlan, reason)
	}
	if len(svi.Addresses) != 0 {
		return targetPlan{vlan: vlan, group: Unchanged, reason: "already_consistent"}
	}
	have := plan.SVI{Admin: svi.Admin, MTU: svi.MTU, VRF: svi.VRF, Anycast: svi.Anycast, IPForward: svi.IPForward, ACLIn: svi.ACLIn}
	want := have
	want.Address = src.Address
	ops := []plan.Op{plan.SVIOp{VLAN: vlan, Have: &have, Want: &want}}
	return safeTarget(cfg, vlan, ops)
}

func mappingChange(cfg *device.Config, mapped []fabric.VLAN, vni fabric.VNI, src source) targetPlan {
	if len(mapped) == 1 {
		vlan := mapped[0]
		if reason := gatewayContext(cfg.Interfaces[vlan.SVI()], src); reason != "" {
			return blockedPlan(vlan, reason)
		}
		if !slices.Equal(cfg.Interfaces[vlan.SVI()].Addresses, []netip.Prefix{src.Address}) {
			return blockedPlan(vlan, "gateway_conflict")
		}
		return targetPlan{vlan: vlan, group: Unchanged, reason: "already_consistent"}
	}
	var candidates []fabric.VLAN
	for vlan, have := range cfg.VLANs {
		svi := cfg.Interfaces[vlan.SVI()]
		if have.VNI == 0 && gatewayContext(svi, src) == "" && slices.Equal(svi.Addresses, []netip.Prefix{src.Address}) {
			candidates = append(candidates, vlan)
		}
	}
	if len(candidates) != 1 {
		return blockedPlan(0, "no_unique_vlan_with_gateway")
	}
	vlan := candidates[0]
	have := cfg.VLANs[vlan]
	want := have
	want.VNI = vni
	return safeTarget(cfg, vlan, []plan.Op{plan.VLANOp{VLAN: vlan, Have: &have, Want: &want}})
}

func gatewayContext(svi device.Interface, src source) string {
	switch {
	case svi.VRF != src.VRF:
		return "vrf_differs"
	case !svi.Anycast || svi.IPForward || svi.Admin == device.AdminDown || len(svi.Unsupported) != 0:
		return "ineligible"
	case len(svi.Secondary) != 0 || (len(svi.Addresses) > 0 && !slices.Equal(svi.Addresses, []netip.Prefix{src.Address})):
		return "gateway_conflict"
	}
	return ""
}

func blockedPlan(vlan fabric.VLAN, reason string) targetPlan {
	return targetPlan{vlan: vlan, group: Blocked, reason: reason}
}

func safeTarget(cfg *device.Config, vlan fabric.VLAN, ops []plan.Op) targetPlan {
	if !vlan.Valid() || !cfg.HostVLAN(vlan) || plan.Safe(cfg, ops) != nil {
		return blockedPlan(vlan, "ineligible")
	}
	return targetPlan{vlan: vlan, ops: ops, group: Ready}
}
