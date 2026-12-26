package plan

import (
	"fmt"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// stpType returns the spanning-tree port type of an edge host port.
func stpType(spec fabric.PortSpec) string {
	switch {
	case !spec.Edge:
		return ""
	case spec.Mode == fabric.PortTrunk:
		return "edge trunk"
	default:
		return "edge"
	}
}

// compileAccess turns the switch's attachments into port intents: the
// port itself, or the port-channel (with its vPC number) and its LACP
// members configured identically.
func compileAccess(d *Desired, r *fabric.Region, sw *fabric.Switch) {
	for _, a := range r.Attachments {
		if a.Kind == fabric.AttachPort && a.Switch != sw.Name {
			continue
		}
		members, onSwitch := a.Members[sw.Name]
		if a.Kind != fabric.AttachPort && !onSwitch {
			continue
		}
		base, mode := accessPortIntent(r, a)
		if a.Kind == fabric.AttachPort {
			name, kind := device.CanonicalInterface(a.Interface)
			port := base
			// Ethernet ports default to shutdown; bundles default to up.
			if kind == device.KindEthernet {
				port.Admin = device.AdminUp
			}
			d.Ports[name] = port
			continue
		}
		if mode == "active" || mode == "passive" {
			d.Features["lacp"] = true
		}
		bundle := base
		if a.Kind == fabric.AttachVPC {
			bundle.VPC = a.PortChannel
		}
		d.Ports[fabric.PortChannelName(a.PortChannel)] = bundle
		for _, m := range members {
			name, _ := device.CanonicalInterface(m)
			member := base
			member.Admin = device.AdminUp
			member.ChannelGroup, member.ChannelMode = a.PortChannel, mode
			if a.Access != nil {
				member.STPPortType = a.Access.MemberSTP
				member.Description = a.Access.MemberDescription(sw.Name, m)
			}
			d.Ports[name] = member
		}
	}
}

func accessPortIntent(r *fabric.Region, a *fabric.Attachment) (PortIntent, string) {
	spec := r.Spec(a)
	base := PortIntent{
		Mode: spec.Mode, VLANs: spec.Networks, MTU: spec.MTU,
		STPPortType: stpType(spec), Description: spec.Description,
	}
	mode := "active"
	if p := a.Access; p != nil {
		base.Exact, base.AllVLANs, base.Native = true, p.AllVLANs, p.NativeVLAN
		base.STPPortType = p.STP
		if p.ChannelMode != "" {
			mode = p.ChannelMode
		}
		if mode == "static" {
			mode = ""
		}
	}
	return base, mode
}

// attachmentVLANs includes inherited profile networks and an explicit native VLAN.
func attachmentVLANs(r *fabric.Region, a *fabric.Attachment) []fabric.VLAN {
	ids := r.Spec(a).Networks
	if a.Access != nil && a.Access.NativeVLAN != 0 {
		ids = append(ids, a.Access.NativeVLAN)
	}
	return ids
}

// CheckAccessVLANs verifies the existing-VLAN prerequisite of server wiring
// assignments against a switch's observed configuration.
func CheckAccessVLANs(r *fabric.Region, sw *fabric.Switch, cfg *device.Config) error {
	for _, a := range r.Attachments {
		if a.Access == nil || !slices.Contains(a.Switches(), sw.Name) {
			continue
		}
		for _, id := range attachmentVLANs(r, a) {
			if r.CoreVLAN(sw, id) || !cfg.HostVLAN(id) {
				return fmt.Errorf("%w: %s requires available VLAN %s", ErrPrerequisite, sw.Name, id)
			}
		}
	}
	return nil
}
