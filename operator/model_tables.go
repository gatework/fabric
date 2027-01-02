package operator

import (
	"context"
	"regexp"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/evidence"
)

// CanonicalInterface accepts unrecognized suffixes. A public model only
// exposes the numeric interface names used on the switch, never free text.
var numberedPort = regexp.MustCompile(`^(Ethernet|port-channel|Vlan|loopback|mgmt|nve)[0-9]{1,8}(/[0-9]{1,8}){0,3}(\.[0-9]{1,8})?$`)

func modelPort(raw string) string {
	name, _ := device.CanonicalInterface(raw)
	if !numberedPort.MatchString(name) {
		return ""
	}
	return name
}

func projectAdditional(ctx context.Context, sw *device.Switch, dim evidence.Dimension, add func(modelRow, bool)) error {
	st := &sw.State
	switch dim {
	case device.DimConfig:
		// Do not serialize a Config, its map keys, or its fingerprint.
		cfg := sw.Config
		if cfg == nil {
			add(modelRow{}, false)
			return nil
		}
		add(modelRow{VLANs: new(len(cfg.VLANs)), VRFs: new(len(cfg.VRFs)), Interfaces: new(len(cfg.Interfaces)), EVPNVNIs: new(len(cfg.EVPN))}, true)
	case device.DimInterfaces:
		for _, i := range st.Interfaces {
			port := modelPort(i.Name)
			add(modelRow{Interface: port, Up: &i.Up}, port != "" && (i.Status == "up" || i.Status == "down"))
		}
	case device.DimVPC:
		projectVPC(st.VPC, add)
	case device.DimOSPF:
		for _, n := range st.OSPF {
			port, router := modelPort(n.Interface), modelAddress(n.RouterID)
			state, _, _ := strings.Cut(n.State, "/")
			switch state {
			case "DOWN", "ATTEMPT", "INIT", "2WAY", "EXSTART", "EXCHANGE", "LOADING", "FULL":
				add(modelRow{Interface: port, Peer: router, Full: &n.Full}, port != "" && router != "")
			default:
				add(modelRow{}, false)
			}
		}
	case device.DimLLDP:
		for _, n := range st.LLDP {
			local := modelPort(n.LocalPort)
			add(modelRow{Interface: local, RemotePort: modelPort(n.RemotePort)}, local != "")
		}
	case device.DimCDP:
		for _, n := range st.Neighbors {
			// A host's remote port can be an arbitrary name.
			local := modelPort(n.LocalPort)
			add(modelRow{Interface: local, RemotePort: modelPort(n.RemotePort)}, local != "")
		}
	case device.DimMACIPs:
		for _, r := range st.MACIPs {
			if err := ctx.Err(); err != nil {
				return err
			}
			row, valid := routeRow(r.MAC, r.Topology, r.NextHops)
			row.IP = modelAddress(r.IP)
			add(row, valid && row.IP != "")
		}
	case device.DimL2Routes:
		for _, r := range st.L2Routes {
			if err := ctx.Err(); err != nil {
				return err
			}
			add(routeRow(r.MAC, r.Topology, r.NextHops))
		}
	}
	return ctx.Err()
}

func routeRow(mac fabric.MAC, topology string, hops []string) (modelRow, bool) {
	address, err := fabric.ParseMAC(string(mac))
	vlan, parseErr := fabric.ParseVLAN(topology)
	row := modelRow{MAC: string(address), VLAN: uint16(vlan), NextHops: new(len(hops))}
	if len(hops) == 1 {
		row.RemoteVTEP = modelAddress(hops[0])
		row.Interface = modelPort(hops[0])
	}
	return row, err == nil && parseErr == nil
}

func projectVPC(v *device.VPCStatus, add func(modelRow, bool)) {
	if v == nil || v.DomainID <= 0 {
		add(modelRow{}, false)
		return
	}
	add(modelRow{DomainID: v.DomainID, PeerOK: &v.PeerOK, KeepaliveOK: &v.KeepaliveOK, VirtualPeerLink: &v.VirtualPeerLink,
		Consistent: new(v.ConsistencyOK && v.PerVLANConsistent && v.Type2Consistent), Members: new(len(v.Members))}, true)
	link := func(row modelRow, vlans string) {
		row.DomainID = v.DomainID
		ids, ok := device.ActiveVLANs(vlans)
		if ok {
			row.ActiveVLANs = ids.Compact()
		}
		add(row, row.MemberID > 0 && row.Interface != "" && (ok || !*row.Up))
	}
	for _, p := range v.PeerLinks {
		link(modelRow{MemberID: p.ID, Interface: modelPort(p.Port), Up: &p.Up, PeerLink: new(true)}, p.VLANs)
	}
	for _, m := range v.Members {
		row := modelRow{
			MemberID: m.ID, Interface: modelPort(m.Port), Up: &m.Up, PeerLink: new(false),
			ViaPeer: &m.ViaPeer, ConsistencyApplicable: new(!m.ConsistencyNA),
		}
		if !m.ConsistencyNA {
			row.Consistent = &m.Consistent
		}
		link(row, m.VLANs)
	}
}
