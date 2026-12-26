package plan

import (
	"fmt"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// AccessTarget identifies a physical port whose connection must be rechecked
// before writing a planned assignment. Empty identities require an idle port.
type AccessTarget struct {
	Port             string `json:"port"`
	ExpectedMAC      string `json:"expected_mac,omitempty"`
	ExpectedNeighbor string `json:"expected_neighbor,omitempty"`
}

// AccessTargets returns the physical ports whose assignment will be changed on
// this switch, including all members of a new port-channel. Replanning may add
// a missing member to a conforming bundle with only declared members. A change
// to an occupied or conflicting bundle needs a separate operator decision.
func AccessTargets(r *fabric.Region, sw *fabric.Switch, cfg *device.Config, ops []Op) ([]AccessTarget, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: %s has no configuration", ErrPrerequisite, sw.Name)
	}
	changes := accessChanges{region: r, ports: map[string]Op{}, lostVLANs: map[fabric.VLAN]bool{}, lacp: cfg.Features["lacp"]}
	for _, op := range ops {
		switch o := op.(type) {
		case VLANOp:
			changes.lostVLANs[o.VLAN] = o.Want == nil || o.Want.Unavailable()
		case FeatureOp:
			if o.Name == "lacp" {
				changes.lacp = o.Enable
			}
		}
		ref := op.Ref()
		if ref.Kind == KindPort || ref.Kind == KindPortChannel || ref.Kind == KindInterface || ref.Kind == KindInterfaceRst {
			changes.ports[ref.Key] = op
		}
	}
	var targets []AccessTarget
	for _, a := range r.Attachments {
		if !slices.Contains(a.Switches(), sw.Name) {
			continue
		}
		next, err := changes.targets(sw.Name, a, cfg)
		if err != nil {
			return nil, err
		}
		targets = append(targets, next...)
	}
	slices.SortFunc(targets, func(a, b AccessTarget) int { return device.ComparePorts(a.Port, b.Port) })
	return targets, nil
}

type accessChanges struct {
	region    *fabric.Region
	ports     map[string]Op
	lostVLANs map[fabric.VLAN]bool
	lacp      bool
}

func (c accessChanges) targets(sw string, a *fabric.Attachment, cfg *device.Config) ([]AccessTarget, error) {
	for _, id := range attachmentVLANs(c.region, a) {
		if c.lostVLANs[id] {
			return nil, fmt.Errorf("%w: %s removes VLAN %s required by %s", ErrUnsafe, sw, id, a.Key())
		}
	}
	members := a.Members[sw]
	bundle := a.Kind != fabric.AttachPort
	if !bundle {
		members = []string{a.Interface}
	}
	po := fabric.PortChannelName(a.PortChannel)
	touched := bundle && c.ports[po] != nil
	createBundle := touched && !c.gainsOnly(a, cfg, po)
	var targets []AccessTarget
	for _, name := range members {
		port, kind := device.CanonicalInterface(name)
		op := c.ports[port]
		touched = touched || op != nil
		if !createBundle && (op == nil || c.gainsOnly(a, cfg, port)) {
			continue
		}
		p, ok := op.(PortOp)
		if kind != device.KindEthernet || op != nil && (!ok || p.Want == nil) {
			return nil, fmt.Errorf("%w: %s %s is not a physical server port assignment", ErrUnsafe, sw, port)
		}
		target := AccessTarget{Port: port}
		if a.Access != nil {
			target.ExpectedMAC, target.ExpectedNeighbor = a.Access.ExpectedEndpoint(sw, name)
		}
		targets = append(targets, target)
	}
	if bundle && requiresLACP(a) && !c.lacp && (touched || cfg.Features["lacp"]) {
		return nil, fmt.Errorf("%w: %s requires LACP", ErrPrerequisite, sw)
	}
	if bundle && touched {
		if err := c.checkBundle(sw, a, cfg); err != nil {
			return nil, err
		}
	}
	return targets, nil
}

// gainsOnly recognizes an existing managed trunk receiving exactly the
// additional VLANs declared by a profile. No physical endpoint is assigned.
// Explicit access policies are authoritative and never use this exception.
func (c accessChanges) gainsOnly(a *fabric.Attachment, cfg *device.Config, name string) bool {
	o, ok := c.ports[name].(PortOp)
	if a.Access != nil || !ok || o.Have == nil || o.Want == nil {
		return false
	}
	i := cfg.Interfaces[name]
	if !i.Layer2 || i.Mode != fabric.PortTrunk || i.Routed || i.PeerLink ||
		i.STPPortType == "network" || len(i.Unsupported) != 0 || i.TrunkAllowed == nil {
		return false
	}
	if i.Kind == device.KindEthernet && (i.ChannelGroup != a.PortChannel || i.VPC != 0) {
		return false
	}
	if i.Kind == device.KindPortChannel && a.Kind != fabric.AttachPort &&
		(a.Kind == fabric.AttachVPC && i.VPC != a.PortChannel || a.Kind == fabric.AttachPortChannel && i.VPC != 0) {
		return false
	}
	have := portOf(i)
	add := PortIntent{Mode: fabric.PortTrunk, VLANs: c.region.Spec(a).Networks}
	return portEqual(*o.Have, have) && portEqual(*o.Want, mergePort(have, add))
}

// CheckAccessBundle validates the final configuration of the designated bundle, including
// foreign members and the LACP dependency on either peer of a repaired vPC.
func CheckAccessBundle(r *fabric.Region, sw *fabric.Switch, a *fabric.Attachment, cfg *device.Config) error {
	if cfg == nil || a.Kind == fabric.AttachPort {
		return fmt.Errorf("%w: missing server bundle on %s", ErrPrerequisite, sw.Name)
	}
	if requiresLACP(a) && !cfg.Features["lacp"] {
		return fmt.Errorf("%w: %s requires LACP", ErrPrerequisite, sw.Name)
	}
	c := accessChanges{region: r}
	if err := c.checkBundle(sw.Name, a, cfg); err != nil {
		return err
	}
	_, mode := accessPortIntent(r, a)
	for _, port := range a.Members[sw.Name] {
		name, _ := device.CanonicalInterface(port)
		if i := cfg.Interfaces[name]; i.ChannelGroup != a.PortChannel || i.ChannelMode != mode {
			return fmt.Errorf("%w: %s %s lacks the declared membership or mode for %s", ErrUnsafe, sw.Name, name, fabric.PortChannelName(a.PortChannel))
		}
	}
	return nil
}

func requiresLACP(a *fabric.Attachment) bool {
	return a.Access == nil || a.Access.ChannelMode != "static" && a.Access.ChannelMode != "on"
}

func (c accessChanges) checkBundle(sw string, a *fabric.Attachment, cfg *device.Config) error {
	po := fabric.PortChannelName(a.PortChannel)
	if op := c.ports[po]; op != nil {
		p, ok := op.(PortOp)
		if _, present := cfg.Interfaces[po]; !c.gainsOnly(a, cfg, po) && (present || !ok || p.Want == nil || p.Have != nil) {
			return fmt.Errorf("%w: %s %s differs from the assigned bundle", ErrUnsafe, sw, po)
		}
	} else {
		i, ok := cfg.Interfaces[po]
		want, _ := accessPortIntent(c.region, a)
		if a.Kind == fabric.AttachVPC {
			want.VPC = a.PortChannel
		}
		have := portOf(i)
		if !ok || i.PeerLink || i.Routed || !i.Layer2 || len(i.Unsupported) > 0 || i.VPC != want.VPC || !portEqual(have, mergePort(have, want)) {
			return fmt.Errorf("%w: %s %s is not a conforming server bundle", ErrUnsafe, sw, po)
		}
	}
	allowed := map[string]bool{}
	for _, name := range a.Members[sw] {
		m, _ := device.CanonicalInterface(name)
		allowed[m] = true
	}
	for name, i := range cfg.Interfaces {
		if i.ChannelGroup == a.PortChannel && !allowed[name] || i.VPC == a.PortChannel && name != po {
			return fmt.Errorf("%w: %s %s claimed by %s", ErrUnsafe, sw, po, name)
		}
	}
	return nil
}
