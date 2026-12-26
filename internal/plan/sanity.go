package plan

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/fabric/device"
)

// ErrUnsafe means a plan would leave the switch with a configuration
// NX-OS rejects or that breaks forwarding.
var ErrUnsafe = errors.New("plan: unsafe result")

// Hazards lists the invariants a configuration violates: overlapping
// addresses within a VRF, a VNI claimed twice, and NVE members or EVPN
// instances whose VNI no VLAN or VRF maps.
func Hazards(cfg *device.Config) []string {
	var out []string
	out = append(out, addressOverlaps(cfg)...)
	out = append(out, vniClaims(cfg)...)
	return out
}

// Safe refuses ops whose simulated result has hazards the observed
// configuration did not already have.
func Safe(cfg *device.Config, ops []Op) error {
	if err := checkTransitions(cfg, ops); err != nil {
		return err
	}
	sim, err := Simulate(cfg, ops)
	if err != nil {
		return err
	}
	before := map[string]bool{}
	for _, h := range Hazards(cfg) {
		before[h] = true
	}
	var added []string
	for _, h := range Hazards(sim) {
		if !before[h] {
			added = append(added, h)
		}
	}
	if len(added) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrUnsafe, strings.Join(added, "; "))
}

func addressOverlaps(cfg *device.Config) []string {
	type owned struct {
		iface string
		pfx   netip.Prefix
	}
	byVRF := map[string][]owned{}
	for _, name := range slices.Sorted(maps.Keys(cfg.Interfaces)) {
		i := cfg.Interfaces[name]
		vrf := i.VRF
		if vrf == "" {
			vrf = "default"
		}
		for _, p := range append(slices.Clone(i.Addresses), i.Secondary...) {
			byVRF[vrf] = append(byVRF[vrf], owned{name, p})
		}
	}
	var out []string
	for _, vrf := range slices.Sorted(maps.Keys(byVRF)) {
		list := byVRF[vrf]
		for i := range list {
			for j := i + 1; j < len(list); j++ {
				a, b := list[i], list[j]
				if a.iface != b.iface && a.pfx.Masked().Overlaps(b.pfx.Masked()) && (a.pfx.Addr() == b.pfx.Addr() || !a.pfx.IsSingleIP() && !b.pfx.IsSingleIP()) {
					out = append(out, fmt.Sprintf("address of %s overlaps %s in vrf %s", b.iface, a.iface, vrf))
				}
			}
		}
	}
	return out
}

func vniClaims(cfg *device.Config) []string {
	var out []string
	for _, s := range cfg.Segments() {
		if len(s.VLANs) > 1 {
			out = append(out, fmt.Sprintf("vni %s mapped by vlans %v", s.VNI, s.VLANs))
		}
		if len(s.VRFs) > 1 {
			out = append(out, fmt.Sprintf("vni %s mapped by vrfs %v", s.VNI, s.VRFs))
		}
		if s.Layer == device.LayerL3 {
			out = append(out, l3Claims(s)...)
		}
		if len(s.VLANs) == 0 {
			if s.EVPN != nil {
				out = append(out, fmt.Sprintf("evpn vni %s has no vlan", s.VNI))
			}
			if s.Member != nil && (!s.Member.AssociateVRF || s.VRF == "") {
				out = append(out, fmt.Sprintf("nve vni %s has no owner", s.VNI))
			}
		}
	}
	return out
}

func l3Claims(s device.Segment) []string {
	var out []string
	if s.EVPN != nil || s.Member != nil && !s.Member.AssociateVRF || s.SVI != nil && s.SVI.Anycast {
		out = append(out, fmt.Sprintf("vni %s used for both L2 and L3", s.VNI))
	}
	if s.Member != nil && s.Member.AssociateVRF && s.VRF == "" {
		out = append(out, fmt.Sprintf("vni %s has no unique vrf", s.VNI))
	}
	if s.SVI != nil && s.SVI.VRF != s.VRF {
		out = append(out, fmt.Sprintf("vni %s svi outside vrf %s", s.VNI, s.VRF))
	}
	return out
}

// checkTransitions catches information loss that cannot be detected by
// examining the final configuration in isolation.
func checkTransitions(cfg *device.Config, ops []Op) error {
	for _, op := range ops {
		switch o := op.(type) {
		case SVIOp:
			i := cfg.Interfaces[o.VLAN.SVI()]
			if o.Want == nil || o.Want.VRF != i.VRF {
				if !removableSVI(&i) {
					return fmt.Errorf("%w: %s has unmanaged L3 configuration", ErrUnsafe, i.Name)
				}
			}
		case InterfaceOp:
			i := cfg.Interfaces[o.Interface]
			if len(i.Addresses) > 1 || len(i.Secondary) > 1 {
				return fmt.Errorf("%w: ambiguous addresses on %s", ErrUnsafe, o.Interface)
			}
			have := l3Of(i)
			if cfg.NVE != nil && !cfg.NVE.Shutdown && o.Interface == cfg.NVE.SourceInterface &&
				(o.Want == nil || o.Want.Secondary != have.Secondary || o.Want.Address != have.Address) {
				return fmt.Errorf("%w: changing addresses of active NVE source %s", ErrUnsafe, o.Interface)
			}
		case NVEOp:
			if cfg.NVE != nil && !cfg.NVE.Shutdown && cfg.NVE.SourceInterface != "" &&
				(o.Want == nil || cfg.NVE.SourceInterface != o.Want.SourceInterface) {
				return fmt.Errorf("%w: changing active NVE source", ErrUnsafe)
			}
		}
	}
	return nil
}
