package provision

import (
	"fmt"

	"github.com/gatework/netops/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/numbering"
)

// AddTenant adds a routed VRF with its L3VNI on every VTEP of the region.
type AddTenant struct {
	Region string
	Name   string
	// L3VNI and VLAN are allocated when zero.
	L3VNI fabric.VNI
	VLAN  fabric.VLAN
}

// Apply validates and adds the tenant.
func (q AddTenant) Apply(in *fabric.Intent, obs *Observation) (Result, error) {
	r, err := region(in, q.Region)
	if err != nil {
		return Result{}, err
	}
	res := Result{Region: r.Name}
	if _, ok := r.Tenant(q.Name); ok || q.Name == "" {
		return res, fmt.Errorf("%w: tenant name %q is empty or taken", ErrConflict, q.Name)
	}
	vlan, err := allocateVLAN(r, obs, q.VLAN, &res)
	if err != nil {
		return res, err
	}
	used := usedVNIs(r, obs)
	vni := q.L3VNI
	if vni != 0 && used.Contains(uint32(vni)) {
		return res, fmt.Errorf("%w: vni %s is already in use", ErrConflict, vni)
	}
	for _, sw := range r.Switches {
		if cfg, ok := obs.config(sw.Name); ok {
			if _, found := cfg.VRFs[q.Name]; found {
				return res, fmt.Errorf("%w: vrf %q already exists on %s", ErrConflict, q.Name, sw.Name)
			}
		}
	}
	if vni == 0 {
		pool := defaultL3VNIs()
		if r.Underlay != nil && r.Underlay.Pools.L3VNIs != nil {
			pool = *r.Underlay.Pools.L3VNIs
		}
		v, err := numbering.Lowest(pool, used)
		if err != nil {
			return res, err
		}
		vni = fabric.VNI(v)
		res.allocate("l3vni", vni)
	}
	r.Tenants = append(r.Tenants, &fabric.Tenant{Name: q.Name, L3VNI: vni, VLAN: vlan})
	res.change("tenants["+q.Name+"]", "新增租户 %s：L3VNI %s，核心 VLAN %s", q.Name, vni, vlan)
	for _, s := range r.VTEPs() {
		res.affect(s.Name)
	}
	return res, nil
}

// usedVNIs reserves even incomplete observed segments. A stray EVPN
// instance or an NVE member is evidence of use, never free capacity.
func usedVNIs(r *fabric.Region, obs *Observation) set.Set[uint32] {
	var used set.Builder[uint32]
	add := func(v fabric.VNI) { used.Add(uint32(v), uint32(v)) }
	for _, t := range r.Tenants {
		add(t.L3VNI)
	}
	for _, n := range r.Networks {
		if v, ok := r.VNIOf(n); ok {
			add(v)
		}
	}
	for _, sw := range r.Switches {
		if cfg, ok := obs.config(sw.Name); ok {
			for _, seg := range cfg.Segments() {
				add(seg.VNI)
			}
		}
	}
	return used.Build()
}
