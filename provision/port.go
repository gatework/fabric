package provision

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/netops/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/numbering"
)

// portFree rejects a port the intent or the switch already uses: a fabric
// link, a peer-link, an attachment, or (when observed) a routed address,
// a bundle membership or a vPC role. An observed switch must have the port.
func portFree(r *fabric.Region, obs *Observation, sw, port string) error {
	for _, l := range r.Links {
		if (l.A.Switch == sw && samePort(l.A.Interface, port)) || (l.B.Switch == sw && samePort(l.B.Interface, port)) {
			return fmt.Errorf("%w: %s %s is a fabric link", ErrInUse, sw, port)
		}
	}
	for _, p := range r.VPCPairs {
		for _, m := range p.Members {
			if m.Switch == sw && occupies(m.PeerLinkPorts, port) {
				return fmt.Errorf("%w: %s %s is a vPC peer-link", ErrInUse, sw, port)
			}
		}
	}
	for _, a := range r.Attachments {
		if occupies(a.Ports(sw), port) {
			return fmt.Errorf("%w: %s %s is assigned to %s", ErrInUse, sw, port, a.Key())
		}
	}
	cfg, ok := obs.config(sw)
	if !ok {
		return nil
	}
	i, ok := cfg.Interfaces[port]
	_, kind := device.CanonicalInterface(port)
	switch {
	case !ok && kind == device.KindPortChannel:
		return nil
	case !ok:
		return fmt.Errorf("%w: %s has no %s", ErrNotFound, sw, port)
	case len(i.Addresses) > 0:
		return fmt.Errorf("%w: %s %s is routed (%s)", ErrInUse, sw, port, i.Addresses[0])
	case i.ChannelGroup != 0:
		return fmt.Errorf("%w: %s %s is a member of port-channel%d", ErrInUse, sw, port, i.ChannelGroup)
	case i.PeerLink || i.VPC != 0:
		return fmt.Errorf("%w: %s %s carries a vPC", ErrInUse, sw, port)
	default:
		return nil
	}
}

func samePort(candidate, canonical string) bool {
	name, _ := device.CanonicalInterface(candidate)
	return name == canonical
}

func occupies(ports []string, canonical string) bool {
	return slices.ContainsFunc(ports, func(p string) bool { return samePort(p, canonical) })
}

// portActive rejects a port the switch reports in use although nothing
// configures it: the link is up or MAC addresses are learned on it. Such a
// port usually carries an undocumented server; reassigning it would cut
// that server off. Without interface or MAC evidence the port is not
// judged.
func portActive(obs *Observation, sw, port string) error {
	if obs == nil {
		return nil
	}
	s, ok := obs.byName[sw]
	if !ok {
		return nil
	}
	if s.Has(device.DimInterfaces) {
		if st, ok := s.State.Port(port); ok && st.Up {
			return fmt.Errorf("%w: %s %s is up (something is connected); use --adopt to take over a connected port", ErrActive, sw, port)
		}
	}
	if s.Has(device.DimMACs) {
		if n := s.State.LearnedOn(port); n > 0 {
			return fmt.Errorf("%w: %s %s has %d learned MAC addresses; use --adopt to take over a connected port", ErrActive, sw, port, n)
		}
	}
	return nil
}

func portChannelPool(r *fabric.Region) *set.Set[uint16] {
	if r.Underlay != nil && r.Underlay.Pools.PortChannels != nil {
		return r.Underlay.Pools.PortChannels
	}
	return set.New(set.Range[uint16]{Min: 1, Max: 4096})
}

// lowestPortChannel returns the lowest bundle number free on every switch.
func lowestPortChannel(r *fabric.Region, obs *Observation, switches []string) (int, error) {
	n, err := numbering.Lowest(portChannelPool(r), usedPortChannels(r, obs, switches))
	return int(n), err
}

func usedPortChannels(r *fabric.Region, obs *Observation, switches []string) *set.Set[uint16] {
	used := set.New[uint16]()
	mark := func(n int) {
		if n > 0 && n <= 4096 {
			used.Add(uint16(n), uint16(n))
		}
	}
	for _, a := range r.Attachments {
		if a.Kind != fabric.AttachPort && slices.ContainsFunc(a.Switches(), func(s string) bool { return slices.Contains(switches, s) }) {
			mark(a.PortChannel)
		}
		if a.Kind == fabric.AttachPort && slices.Contains(switches, a.Switch) {
			if name, kind := device.CanonicalInterface(a.Interface); kind == device.KindPortChannel {
				mark(portNumber(name))
			}
		}
	}
	for _, p := range r.VPCPairs {
		if p.PortChannel != 0 && slices.ContainsFunc(p.Names(), func(s string) bool { return slices.Contains(switches, s) }) {
			mark(p.PortChannel)
		}
	}
	for _, sw := range switches {
		observedPortChannels(obs, sw, mark)
	}
	return used
}

func observedPortChannels(obs *Observation, sw string, mark func(int)) {
	if cfg, ok := obs.config(sw); ok {
		for name, i := range cfg.Interfaces {
			mark(i.ChannelGroup)
			mark(i.VPC)
			if i.Kind == device.KindPortChannel {
				mark(portNumber(name))
			}
		}
	}
	if st, ok := obs.state(sw); ok {
		for _, pc := range st.PortChannels {
			mark(pc.Group)
		}
		for _, iface := range st.Interfaces {
			mark(iface.PortChannel)
			if p, k := device.CanonicalInterface(iface.Name); k == device.KindPortChannel {
				mark(portNumber(p))
			}
		}
		if st.VPC != nil {
			for _, m := range st.VPC.Members {
				mark(m.ID)
				if p, k := device.CanonicalInterface(m.Port); k == device.KindPortChannel {
					mark(portNumber(p))
				}
			}
		}
	}
}

// CheckAccessBundleNumber verifies that a new logical bundle has no operational claim on its number.
func CheckAccessBundleNumber(sw *device.Switch, id int, vpc bool) error {
	if id < 1 || id > 4096 || sw == nil || !sw.Configured() || !sw.Has(device.DimInterfaces) || !sw.Has(device.DimPortChannels) ||
		(vpc || sw.Config.VPC != nil) && (!sw.Has(device.DimVPC) || sw.State.VPC == nil) {
		return fmt.Errorf("%w: incomplete operating evidence for port-channel%d", ErrNotFound, id)
	}
	po := fabric.PortChannelName(id)
	occupied := func() error { return fmt.Errorf("%w: %s %s has an existing operational claim", ErrInUse, sw.Name, po) }
	for _, pc := range sw.State.PortChannels {
		if pc.Group == id || samePort(pc.Name, po) {
			return occupied()
		}
	}
	for _, i := range sw.State.Interfaces {
		if i.PortChannel == id || samePort(i.Name, po) {
			return occupied()
		}
	}
	if sw.State.VPC != nil {
		for _, m := range sw.State.VPC.Members {
			if m.ID == id || samePort(m.Port, po) {
				return occupied()
			}
		}
	}
	return nil
}

func portNumber(name string) int {
	n := 0
	for _, c := range strings.TrimPrefix(name, "port-channel") {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// AssignPort assigns host ports: one port, an LACP bundle on one switch,
// or an LACP bundle across both members of a vPC pair. Networks the ports
// need are extended to the switches that lack them.
type AssignPort struct {
	Kind fabric.AttachmentKind
	// Switch is the port's switch, or any member of the vPC pair.
	Switch    string
	Interface string
	// Members lists bundle ports per switch.
	Members map[string][]string
	// PortChannel is allocated when zero.
	PortChannel int
	Profile     string
	Description string
	Mode        fabric.PortMode
	Networks    []fabric.VLAN
	MTU         int
	Edge        bool
	// Adopt takes over ports that are up or learn MAC addresses: bringing
	// an existing, connected server under the intent.
	Adopt bool
}

// Apply validates, allocates and assigns.
func (q AssignPort) Apply(in *fabric.Intent, obs *Observation) (Result, error) {
	r, _, err := regionOf(in, q.Switch)
	if err != nil {
		return Result{}, err
	}
	res := Result{Region: r.Name}
	a := &fabric.Attachment{Kind: q.Kind, Switch: q.Switch, Profile: q.Profile, Description: q.Description,
		Mode: q.Mode, Networks: slices.Clone(q.Networks), MTU: q.MTU, Edge: q.Edge, PortChannel: q.PortChannel}
	if err := q.ports(r, obs, a, &res); err != nil {
		return res, err
	}
	if err := extendNetworks(r, a, &res); err != nil {
		return res, err
	}
	r.Attachments = append(r.Attachments, a)
	spec := r.Spec(a)
	res.change("attachments["+a.Key()+"]", "分配 %s：%s %s%s", a.Key(), spec.Mode, vlanText(spec.Networks), descText(spec.Description))
	res.affect(a.Switches()...)
	return res, nil
}

func vlanText(vlans []fabric.VLAN) string {
	s := numbering.Of[uint16]()
	for _, v := range vlans {
		s.Add(uint16(v), uint16(v))
	}
	return "VLAN " + s.Compact()
}

func descText(d string) string {
	if d == "" {
		return ""
	}
	return "，描述 " + d
}

func (q AssignPort) ports(r *fabric.Region, obs *Observation, a *fabric.Attachment, res *Result) error {
	switch q.Kind {
	case fabric.AttachPort:
		port, _ := device.CanonicalInterface(q.Interface)
		a.Interface = port
		return q.assignable(r, obs, q.Switch, port)
	case fabric.AttachPortChannel:
		if len(q.Members) != 1 || len(q.Members[q.Switch]) == 0 {
			return fmt.Errorf("%w: a port-channel needs members on %s only", ErrConflict, q.Switch)
		}
	case fabric.AttachVPC:
		pair, ok := r.Pair(q.Switch)
		if !ok {
			return fmt.Errorf("%w: %s is not in a vPC pair", ErrConflict, q.Switch)
		}
		a.Switch = pair.Members[0].Switch
		for _, name := range pair.Names() {
			if len(q.Members[name]) == 0 {
				return fmt.Errorf("%w: a vPC needs members on %s", ErrConflict, name)
			}
		}
		if len(q.Members) != 2 {
			return fmt.Errorf("%w: a vPC has members on exactly the two peers", ErrConflict)
		}
	}
	a.Members = map[string][]string{}
	for _, sw := range slices.Sorted(maps.Keys(q.Members)) {
		for _, m := range q.Members[sw] {
			port, _ := device.CanonicalInterface(m)
			if err := q.assignable(r, obs, sw, port); err != nil {
				return err
			}
			a.Members[sw] = append(a.Members[sw], port)
		}
	}
	if a.PortChannel == 0 {
		po, err := lowestPortChannel(r, obs, a.Switches())
		if err != nil {
			return err
		}
		a.PortChannel = po
		res.allocate("port-channel", po)
	}
	for _, sw := range a.Switches() {
		if err := portFree(r, obs, sw, fabric.PortChannelName(a.PortChannel)); err != nil {
			return err
		}
	}
	return nil
}

// extendNetworks places the attachment's networks on its switches when a
// network is limited to other switches.
func extendNetworks(r *fabric.Region, a *fabric.Attachment, res *Result) error {
	spec := r.Spec(a)
	if len(spec.Networks) == 0 {
		return fmt.Errorf("%w: the port carries no network", ErrConflict)
	}
	for _, vlan := range spec.Networks {
		n, ok := r.Network(vlan)
		if !ok {
			return fmt.Errorf("%w: network %s", ErrNotFound, vlan)
		}
		for _, name := range a.Switches() {
			s, ok := r.Switch(name)
			if !ok || r.Carries(n, s) || len(n.Switches) == 0 {
				continue
			}
			n.Switches = append(n.Switches, name)
			slices.Sort(n.Switches)
			res.change("networks["+vlan.String()+"]", "网络 %s 扩展到 %s（端口需要）", vlan, name)
		}
	}
	return nil
}

// ReleasePort returns an attachment's ports to factory state. Naming any
// port of a bundle (a member or the port-channel) releases the bundle.
type ReleasePort struct {
	Switch    string
	Interface string
}

// Apply validates and releases.
func (q ReleasePort) Apply(in *fabric.Intent, _ *Observation) (Result, error) {
	r, _, err := regionOf(in, q.Switch)
	if err != nil {
		return Result{}, err
	}
	res := Result{Region: r.Name}
	port, _ := device.CanonicalInterface(q.Interface)
	i := slices.IndexFunc(r.Attachments, func(a *fabric.Attachment) bool { return slices.Contains(a.Ports(q.Switch), port) })
	if i < 0 {
		return res, fmt.Errorf("%w: no attachment uses %s %s", ErrNotFound, q.Switch, port)
	}
	a := r.Attachments[i]
	r.Attachments = slices.Delete(r.Attachments, i, i+1)
	for _, sw := range a.Switches() {
		res.reset(sw, a.Ports(sw)...)
	}
	res.change("attachments["+a.Key()+"]", "回收 %s，端口恢复出厂并关闭", a.Key())
	return res, nil
}

// FreePort is a port that can be assigned.
type FreePort struct {
	Interface string `json:"interface"`
	Status    string `json:"status"`
	// MACs counts addresses learned on the port: a port that learns is
	// connected even when nothing configures it.
	MACs int `json:"macs,omitempty"`
	// Described is set when the port has a description.
	Described bool `json:"described,omitempty"`
}

// Free lists the switch's Ethernet ports that nothing uses, with their
// link status; ports that are up or described come last.
func Free(in *fabric.Intent, obs *Observation, name string) ([]FreePort, error) {
	r, _, err := regionOf(in, name)
	if err != nil {
		return nil, err
	}
	cfg, ok := obs.config(name)
	if !ok {
		return nil, fmt.Errorf("%w: no observation of %s", ErrNotFound, name)
	}
	st, _ := obs.state(name)
	var quiet, busy []FreePort
	for _, port := range slices.SortedFunc(maps.Keys(cfg.Interfaces), device.ComparePorts) {
		i := cfg.Interfaces[port]
		if i.Kind != device.KindEthernet || strings.Contains(port, ".") || portFree(r, obs, name, port) != nil {
			continue
		}
		fp := FreePort{Interface: port, MACs: st.LearnedOn(port), Described: i.Description != ""}
		if p, ok := st.Port(port); ok {
			fp.Status = p.Status
		}
		if fp.Status == "up" || fp.MACs > 0 || i.Description != "" {
			busy = append(busy, fp)
		} else {
			quiet = append(quiet, fp)
		}
	}
	return append(quiet, busy...), nil
}

// assignable is portFree plus, unless the operator adopts a connected
// port, portActive.
func (q AssignPort) assignable(r *fabric.Region, obs *Observation, sw, port string) error {
	if err := portFree(r, obs, sw, port); err != nil {
		return err
	}
	if q.Adopt {
		return nil
	}
	return portActive(obs, sw, port)
}
