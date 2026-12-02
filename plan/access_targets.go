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
		if a.Access == nil || !slices.Contains(a.Switches(), sw.Name) {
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
	for _, id := range append(slices.Clone(a.Networks), a.Access.NativeVLAN) {
		if c.lostVLANs[id] {
			return nil, fmt.Errorf("%w: %s removes VLAN %s required by %s", ErrUnsafe, sw, id, a.Key())
		}
	}
	members := a.Members[sw]
	if a.Kind == fabric.AttachPort {
		members = []string{a.Interface}
	}
	var targets []AccessTarget
	createBundle := a.Kind != fabric.AttachPort && c.ports[fabric.PortChannelName(a.PortChannel)] != nil
	for _, name := range members {
		port, _ := device.CanonicalInterface(name)
		op := c.ports[port]
		if op == nil && !createBundle {
			continue
		}
		if op != nil {
			p, ok := op.(PortOp)
			if !ok || p.Want == nil {
				return nil, fmt.Errorf("%w: %s %s is a server port", ErrUnsafe, sw, port)
			}
		}
		mac, neighbor := a.Access.ExpectedEndpoint(sw, name)
		targets = append(targets, AccessTarget{Port: port, ExpectedMAC: mac, ExpectedNeighbor: neighbor})
	}
	if a.Kind != fabric.AttachPort && requiresLACP(a) && !c.lacp {
		return nil, fmt.Errorf("%w: %s requires LACP", ErrPrerequisite, sw)
	}
	if len(targets) > 0 && a.Kind != fabric.AttachPort {
		if err := c.checkBundle(sw, a, cfg); err != nil {
			return nil, err
		}
	}
	return targets, nil
}

// CheckAccessBundle validates the final configuration of the designated bundle, including
// foreign members and the LACP dependency on either peer of a repaired vPC.
func CheckAccessBundle(r *fabric.Region, sw *fabric.Switch, a *fabric.Attachment, cfg *device.Config) error {
	if cfg == nil || a.Access == nil || a.Kind == fabric.AttachPort {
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
	return a.Access.ChannelMode != "static" && a.Access.ChannelMode != "on"
}

func (c accessChanges) checkBundle(sw string, a *fabric.Attachment, cfg *device.Config) error {
	po := fabric.PortChannelName(a.PortChannel)
	if op := c.ports[po]; op != nil {
		p, ok := op.(PortOp)
		if _, present := cfg.Interfaces[po]; present || !ok || p.Want == nil || p.Have != nil {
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
