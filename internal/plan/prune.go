package plan

import "github.com/gatework/fabric/device"

// pruneSegments evaluates a whole segment before selecting any of its
// components. An incomplete or ambiguous segment is not proof of ownership.
func pruneSegments(d *Desired, cfg *device.Config) []Op {
	candidates, retiring := pruneCandidates(d, cfg)
	// An undeclared VRF and its gateways may retire together. A remaining
	// interface, route, service or policy protects the routing domain.
	protected := protectedVRFs(d, cfg, retiring)
	var ops []Op
	for _, s := range candidates {
		v, _ := s.VLAN()
		if s.SVI != nil && protected[s.SVI.VRF] {
			continue
		}
		if s.Layer == device.LayerL3 {
			ops = append(ops, VRFOp{Name: s.VRF, Have: new(cfg.VRFs[s.VRF])})
			if cfg.BGP != nil {
				if b, ok := cfg.BGP.VRFs[s.VRF]; ok {
					ops = append(ops, BGPVRFOp{ASN: cfg.BGP.ASN, VRF: s.VRF, Have: &b})
				}
			}
		} else {
			ops = append(ops, EVPNOp{VNI: s.VNI, Have: s.EVPN})
		}
		ops = append(ops, VLANOp{VLAN: v, Have: new(cfg.VLANs[v])},
			NVEMemberOp{VNI: s.VNI, NVE: cfg.NVE.Name, Have: s.Member})
		if s.SVI != nil {
			ops = append(ops, SVIOp{VLAN: v, Have: new(sviOf(*s.SVI))})
		}
	}
	return ops
}

func pruneCandidates(d *Desired, cfg *device.Config) ([]device.Segment, map[string]bool) {
	var candidates []device.Segment
	retiring := map[string]bool{}
	for _, s := range cfg.Segments() {
		v, unique := s.VLAN()
		if !unique || len(s.Gaps()) != 0 || d.retains(v, s.VNI) || d.Remove.Networks[v] != 0 ||
			!removableSVI(s.SVI) || vlanUser(cfg, v) != "" || cfg.NVEInfraVLANs != nil && cfg.NVEInfraVLANs.Contains(uint16(v)) {
			continue
		}
		if s.Layer == device.LayerL3 {
			if s.EVPN != nil || s.SVI.Anycast || len(s.SVI.Addresses) != 0 || cfg.VLANs[v].Unavailable() {
				continue
			}
		} else if !cfg.HostVLAN(v) || s.SVI != nil && !s.SVI.Anycast {
			continue
		}
		candidates = append(candidates, s)
		if s.SVI != nil {
			retiring[v.SVI()] = true
		}
	}

	return candidates, retiring
}

func protectedVRFs(d *Desired, cfg *device.Config, retiring map[string]bool) map[string]bool {
	keep := map[string]bool{"": true, "default": true, "management": true}
	for name := range d.VRFs {
		keep[name] = true
	}
	for name := range d.BGPVRFs {
		keep[name] = true
	}
	for _, i := range d.SVIs {
		keep[i.VRF] = true
	}
	for name, vrf := range cfg.VRFs {
		if len(vrf.Routes)+len(vrf.Exports) > 0 {
			keep[name] = true
		}
		for _, route := range vrf.Routes {
			keep[route.NextHopVRF] = true
		}
	}
	if cfg.BGP != nil {
		for name, b := range cfg.BGP.VRFs {
			if len(b.Neighbors)+len(b.Redistribute)+len(b.Networks) > 0 || b.DefaultOriginate || b.MaximumPathsIBGP != 0 {
				keep[name] = true
			}
		}
	}
	for key, i := range cfg.Interfaces {
		if _, known := cfg.VRFs[i.VRF]; !known || !retiring[key] {
			keep[i.VRF] = true
		}
	}
	if cfg.VPC != nil {
		keep[cfg.VPC.KeepaliveVRF] = true
	}
	for _, server := range cfg.Management.NTP.Servers {
		keep[server.VRF] = true
	}
	for _, server := range cfg.Management.Logging.Servers {
		keep[server.VRF] = true
	}
	for _, server := range d.NTPServers {
		keep[server.VRF] = true
	}
	for _, server := range d.LogServers {
		keep[server.VRF] = true
	}
	return keep
}
