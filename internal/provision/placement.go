package provision

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// Placement authorizes adding one declared network to an additional VTEP.
type Placement struct {
	Switch string      `json:"switch"`
	VLAN   fabric.VLAN `json:"vlan"`
	VNI    fabric.VNI  `json:"vni"`
}

func resolveProfile(l *AccessLink, r *fabric.Region) error {
	edge := false
	if l.Profile != "" {
		p, ok := r.Profile(l.Profile)
		if !ok {
			return fmt.Errorf("%w: profile %q", ErrNotFound, l.Profile)
		}
		if l.Mode == "" {
			l.Mode = p.Mode.String()
		}
		if l.MTU == 0 {
			l.MTU = p.MTU
		}
		if l.VLANs == "" && !l.AllVLANs {
			var ids []string
			for _, id := range p.Networks {
				ids = append(ids, id.String())
			}
			l.VLANs = strings.Join(ids, ",")
		}
		edge = p.Edge
	}
	if l.Edge != nil {
		if l.STP != "" {
			return fmt.Errorf("%w: specify either edge or STP", fabric.ErrInvalid)
		}
		edge = *l.Edge
	}
	if l.STP == "" && edge {
		l.STP = "edge"
		if l.Mode == "trunk" {
			l.STP = "edge trunk"
		}
	}
	// Resolved wiring records concrete values, independent of later profile edits.
	l.Profile, l.Edge = "", nil
	return nil
}

func (b assignmentBatch) placeNetworks(r *fabric.Region, a *fabric.Attachment, res *Result, extend bool) error {
	if extend && a.Access.AllVLANs {
		return fmt.Errorf("%w: network extension requires a finite VLAN list", ErrConflict)
	}
	for _, name := range a.Switches() {
		sw, found := r.Switch(name)
		cfg, observed := b.obs.config(name)
		if !found || !observed {
			return fmt.Errorf("%w: %s needs inventory and configuration evidence", ErrNotFound, name)
		}
		if a.Access.AllVLANs && sw.Role.VTEP() {
			if err := checkOpenTrunk(r, sw, cfg); err != nil {
				return err
			}
		}
		for _, vlan := range append(slices.Clone(a.Networks), a.Access.NativeVLAN) {
			if vlan == 0 {
				continue
			}
			if err := placeNetwork(res, r, sw, cfg, vlan, extend); err != nil {
				return err
			}
		}
	}
	return nil
}

// An open trunk also carries existing VLANs outside its named planes.
func checkOpenTrunk(r *fabric.Region, sw *fabric.Switch, cfg *device.Config) error {
	for _, n := range r.Networks {
		if cfg.HostVLAN(n.VLAN) {
			if err := checkBinding(r, n, sw, cfg); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkBinding(r *fabric.Region, n *fabric.Network, sw *fabric.Switch, cfg *device.Config) error {
	if !r.Carries(n, sw) {
		return fmt.Errorf("%w: VLAN %s on %s is outside its declared placement", ErrConflict, n.VLAN, sw.Name)
	}
	vni, ok := r.VNIOf(n)
	if !ok || cfg.VLANs[n.VLAN].VNI == 0 {
		return fmt.Errorf("%w: VLAN %s on %s lacks a VNI binding", ErrNotFound, n.VLAN, sw.Name)
	}
	if cfg.VLANs[n.VLAN].VNI != vni {
		return fmt.Errorf("%w: VLAN %s on %s has a different VNI", ErrConflict, n.VLAN, sw.Name)
	}
	return nil
}

func unclaimed(cfg *device.Config, id fabric.VLAN, vni fabric.VNI) bool {
	_, vlan := cfg.VLANs[id]
	_, svi := cfg.Interfaces[id.SVI()]
	_, evpn := cfg.EVPN[vni]
	if vlan || svi || evpn || cfg.NVEInfraVLANs != nil && cfg.NVEInfraVLANs.Contains(uint16(id)) {
		return false
	}
	if cfg.NVE != nil {
		if _, found := cfg.NVE.Members[vni]; found {
			return false
		}
	}
	for _, v := range cfg.VLANs {
		if v.VNI == vni {
			return false
		}
	}
	for _, v := range cfg.VRFs {
		if v.VNI == vni {
			return false
		}
	}
	return true
}

func placeNetwork(res *Result, r *fabric.Region, sw *fabric.Switch, cfg *device.Config, vlan fabric.VLAN, extend bool) error {
	name := sw.Name
	n, declared := r.Network(vlan)
	if cfg.HostVLAN(vlan) && !r.CoreVLAN(sw, vlan) {
		// A local VLAN is sufficient only outside the managed overlay.
		// Existing claims cannot authorize placement or an implicit adoption,
		// even when the operator permits creating missing network objects.
		if !declared || !sw.Role.VTEP() {
			return nil
		}
		return checkBinding(r, n, sw, cfg)
	}
	if !extend || !declared || !sw.Role.VTEP() || r.CoreVLAN(sw, vlan) {
		return fmt.Errorf("%w: VLAN %s on %s is unavailable or reserved", ErrNotFound, vlan, name)
	}
	vni, ok := r.VNIOf(n)
	placement := Placement{Switch: name, VLAN: vlan, VNI: vni}
	if slices.Contains(res.Extensions, placement) {
		return nil
	}
	if !ok || n.Placement != fabric.PlaceSelected || r.Carries(n, sw) || !unclaimed(cfg, vlan, vni) {
		return fmt.Errorf("%w: cannot extend VLAN %s on %s over existing claims or drift", ErrConflict, vlan, name)
	}
	n.Switches = append(n.Switches, name)
	slices.Sort(n.Switches)
	res.Extensions = append(res.Extensions, placement)
	res.change("networks["+vlan.String()+"]", "网络 %s 扩展到 %s", vlan, name)
	return nil
}
