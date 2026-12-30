package provision

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/numbering"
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
			return fmt.Errorf("%w: %s %s is up (something is connected)", ErrActive, sw, port)
		}
	}
	if s.Has(device.DimMACs) {
		if n := s.State.LearnedOn(port); n > 0 {
			return fmt.Errorf("%w: %s %s has %d learned MAC addresses", ErrActive, sw, port, n)
		}
	}
	return nil
}

func portChannelPool(r *fabric.Region) set.Set[uint16] {
	if r.Underlay != nil && r.Underlay.Pools.PortChannels != nil {
		return *r.Underlay.Pools.PortChannels
	}
	return set.New(set.Range[uint16]{Min: 1, Max: 4096})
}

// lowestPortChannel returns the lowest bundle number free on every switch.
func lowestPortChannel(r *fabric.Region, obs *Observation, switches []string) (int, error) {
	var used set.Builder[uint16]
	collectPortChannels(&used, r, obs, switches)
	n, err := numbering.Lowest(portChannelPool(r), used.Build())
	return int(n), err
}

func collectPortChannels(used *set.Builder[uint16], r *fabric.Region, obs *Observation, switches []string) {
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
	i := slices.IndexFunc(r.Attachments, func(a *fabric.Attachment) bool { return occupies(a.Ports(q.Switch), port) })
	if i < 0 {
		return res, fmt.Errorf("%w: no attachment uses %s %s", ErrNotFound, q.Switch, port)
	}
	a := r.Attachments[i]
	r.Attachments = slices.Delete(r.Attachments, i, i+1)
	for _, sw := range a.Switches() {
		for _, name := range a.Ports(sw) {
			res.reset(sw, fabric.CanonicalPort(name))
		}
	}
	res.change("attachments["+a.Key()+"]", "回收 %s，端口恢复出厂并关闭", a.Key())
	return res, nil
}

// FreePort is a port that can be assigned.
type FreePort struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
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
	ports := ObserveAccessPorts(obs.byName[name])
	var quiet, busy []FreePort
	for _, port := range slices.SortedFunc(maps.Keys(cfg.Interfaces), device.ComparePorts) {
		i := cfg.Interfaces[port]
		if i.Kind != device.KindEthernet || strings.Contains(port, ".") || portFree(r, obs, name, port) != nil {
			continue
		}
		reason := portExclusion(ports.Check(port, "", ""))
		fp := FreePort{Available: reason == "", Reason: reason, Interface: port, MACs: st.LearnedOn(port), Described: i.Description != ""}
		if p, ok := st.Port(port); ok {
			fp.Status = p.Status
		}
		if !fp.Available {
			busy = append(busy, fp)
		} else {
			quiet = append(quiet, fp)
		}
	}
	return append(quiet, busy...), nil
}
