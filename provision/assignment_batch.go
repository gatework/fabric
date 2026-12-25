package provision

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/netops/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/numbering"
)

type assignmentBatch struct {
	obs *Observation
	// reserved contains every explicitly requested interface (including Po).
	reserved    map[jack]bool
	occupied    map[jack]bool
	evidence    map[string]*AccessPorts
	candidates  map[string][]string
	cursor      map[string]int
	serverLinks map[[2]string]bool
	serverNICs  map[[2]string]bool
}

func newBatch(in *fabric.Intent, links []AccessLink, obs *Observation) assignmentBatch {
	b := assignmentBatch{
		obs: obs, reserved: map[jack]bool{}, occupied: map[jack]bool{},
		evidence: map[string]*AccessPorts{}, candidates: map[string][]string{}, cursor: map[string]int{},
		serverLinks: map[[2]string]bool{}, serverNICs: map[[2]string]bool{},
	}
	for _, r := range in.Regions {
		b.indexRegion(r)
	}
	for _, l := range links {
		for _, m := range l.Members {
			if m.Port != "auto" {
				port, _ := device.CanonicalInterface(m.Port)
				b.reserved[jack{m.Switch, port}] = true
			}
			if l.PortChannel > 0 {
				b.reserved[jack{m.Switch, fabric.PortChannelName(l.PortChannel)}] = true
			}
		}
	}
	return b
}

func (b assignmentBatch) indexRegion(r *fabric.Region) {
	mark := func(sw, port string) { b.occupied[jack{sw, fabric.CanonicalPort(port)}] = true }
	for _, l := range r.Links {
		mark(l.A.Switch, l.A.Interface)
		mark(l.B.Switch, l.B.Interface)
	}
	for _, pair := range r.VPCPairs {
		for _, m := range pair.Members {
			for _, port := range m.PeerLinkPorts {
				mark(m.Switch, port)
			}
			if pair.PeerLink == fabric.PeerLinkPhysical {
				mark(m.Switch, fabric.PortChannelName(pair.PortChannel))
			}
		}
	}
	for _, a := range r.Attachments {
		b.recordServer(a)
		for _, sw := range a.Switches() {
			for _, port := range a.Ports(sw) {
				mark(sw, port)
			}
		}
	}
}

func (b assignmentBatch) resolve(in *fabric.Intent, l AccessLink) (*fabric.Region, *fabric.Attachment, AccessLink, error) {
	a, err := l.attachment()
	if err != nil {
		return nil, nil, l, err
	}
	if err := b.checkServer(l); err != nil {
		return nil, nil, l, err
	}
	r, _, err := regionOf(in, l.Members[0].Switch)
	if err != nil {
		return nil, nil, l, err
	}
	l.Members = slices.Clone(l.Members)
	a.Switch = l.Members[0].Switch
	a.Members = map[string][]string{}
	if err := b.cables(r, &l, a); err != nil {
		return nil, nil, l, err
	}
	switches := slices.Sorted(maps.Keys(a.Members))
	if err := b.checkNetworks(switches, a.Networks, a.Access.NativeVLAN); err != nil {
		return nil, nil, l, err
	}
	if a.Kind == fabric.AttachVPC {
		if err := VerifyAccessPair(r, b.obs, switches[0]); err != nil {
			return nil, nil, l, err
		}
	}
	if a.Kind != fabric.AttachPort {
		a.PortChannel, err = b.bundleNumber(r, switches, l.PortChannel)
		if err != nil {
			return nil, nil, l, err
		}
	}
	if a.Kind == fabric.AttachPort {
		a.Interface = l.Members[0].Port
		a.Members = nil
	} else {
		if a.Kind == fabric.AttachVPC {
			pair, ok := r.Pair(a.Switch)
			if !ok || len(a.Members[pair.Other(a.Switch)]) == 0 {
				return nil, nil, l, fmt.Errorf("%w: vPC members must use the registered pair", ErrConflict)
			}
			a.Switch = pair.Members[0].Switch
		}
		for _, sw := range switches {
			if err := CheckAccessBundleNumber(b.obs.byName[sw], a.PortChannel, a.Kind == fabric.AttachVPC); err != nil {
				return nil, nil, l, err
			}
		}
	}
	for _, sw := range a.Switches() {
		for _, port := range a.Ports(sw) {
			b.occupied[jack{sw, port}] = true
		}
	}
	l.PortChannel, l.Mode, l.Kind = a.PortChannel, a.Mode.String(), a.Kind.String()
	for _, m := range l.Members {
		setPortValue(a.Access.ExpectedMACs, m.Switch, m.Port, m.ExpectedMAC)
		setPortValue(a.Access.ExpectedNeighbors, m.Switch, m.Port, m.ExpectedNeighbor)
		setPortValue(a.Access.NICs, m.Switch, m.Port, m.NIC)
		setPortValue(a.Access.MemberDescriptions, m.Switch, m.Port, m.Description)
	}
	if a.Kind == fabric.AttachPort && l.Members[0].Description != "" {
		a.Description = l.Members[0].Description
	}
	b.recordServer(a)
	return r, a, l, nil
}

func (b assignmentBatch) cables(r *fabric.Region, l *AccessLink, a *fabric.Attachment) error {
	chosen := map[jack]bool{}
	for n, m := range l.Members {
		port, err := b.cable(r, m, chosen)
		if err != nil {
			if m.Source != "" {
				return fmt.Errorf("%s: %w", m.Source, err)
			}
			return err
		}
		chosen[jack{m.Switch, port}] = true
		l.Members[n].Port = port
		a.Members[m.Switch] = append(a.Members[m.Switch], port)
	}
	return nil
}

func (b assignmentBatch) cable(r *fabric.Region, m AccessMember, chosen map[jack]bool) (string, error) {
	sw, err := observedTarget(r, b.obs, m.Switch)
	if err != nil {
		return "", err
	}
	return b.resolvePort(sw, m, chosen)
}

func observedTarget(r *fabric.Region, obs *Observation, name string) (*device.Switch, error) {
	intent, ok := r.Switch(name)
	if !ok {
		return nil, fmt.Errorf("%w: %s is outside region %s", ErrConflict, name, r.Name)
	}
	if obs == nil || obs.byMgmt[intent.Mgmt.Addr] == nil {
		return nil, fmt.Errorf("%w: %s needs complete configuration evidence at its management address", ErrNotFound, name)
	}
	sw := obs.byMgmt[intent.Mgmt.Addr]
	if !intent.MatchesHostname(sw.Config.Hostname) {
		return nil, fmt.Errorf("%w: %s does not identify the observed switch", ErrConflict, name)
	}
	return sw, nil
}

func (b assignmentBatch) recordServer(a *fabric.Attachment) {
	p := a.Access
	if p == nil || p.Server == "" {
		return
	}
	if p.Link != "" {
		b.serverLinks[[2]string{p.Server, p.Link}] = true
	}
	for _, ports := range p.NICs {
		for _, nic := range ports {
			b.serverNICs[[2]string{p.Server, nic}] = true
		}
	}
}

func (b assignmentBatch) checkServer(l AccessLink) error {
	if l.Server != "" && l.ID != "" && b.serverLinks[[2]string{l.Server, l.ID}] {
		return fmt.Errorf("%w: %s link %s already assigned", ErrInUse, l.Server, l.ID)
	}
	nics := map[string]bool{}
	for _, m := range l.Members {
		if m.NIC == "" {
			continue
		}
		if nics[m.NIC] {
			return fmt.Errorf("%w: NIC %s is used twice in link %s", ErrConflict, m.NIC, l.ID)
		}
		if l.Server != "" && b.serverNICs[[2]string{l.Server, m.NIC}] {
			return fmt.Errorf("%w: %s NIC %s already assigned", ErrInUse, l.Server, m.NIC)
		}
		nics[m.NIC] = true
	}
	return nil
}

func setPortValue(dst map[string]map[string]string, sw, port, value string) {
	if value == "" {
		return
	}
	if dst[sw] == nil {
		dst[sw] = map[string]string{}
	}
	dst[sw][port] = value
}

func (b assignmentBatch) checkNetworks(switches []string, vlans []fabric.VLAN, native fabric.VLAN) error {
	var failures []error
	for _, name := range switches {
		cfg := b.obs.byName[name].Config
		for _, vlan := range append(slices.Clone(vlans), native) {
			if vlan != 0 && !cfg.HostVLAN(vlan) {
				failures = append(failures, fmt.Errorf("%w: VLAN %s on %s is unavailable or reserved", ErrNotFound, vlan, name))
			}
		}
	}
	return errors.Join(failures...)
}

// VerifyAccessPair requires complete configuration from the two registered
// peers and verifies both domain and peer-link identity before a vPC change.
func VerifyAccessPair(r *fabric.Region, obs *Observation, first string) error {
	pair, ok := r.Pair(first)
	if !ok {
		return fmt.Errorf("%w: %s has no declared vPC pair", ErrConflict, first)
	}
	for _, name := range pair.Names() {
		target, err := observedTarget(r, obs, name)
		if err != nil {
			return err
		}
		status := target.State.VPC
		if !target.Has(device.DimVPC) || status == nil || status.DomainID != pair.Domain || !status.PeerOK || !status.KeepaliveOK {
			return fmt.Errorf("%w: %s needs runtime evidence of vPC domain %d", ErrNotFound, name, pair.Domain)
		}
		cfg := target.Config
		d := cfg.VPC
		if d == nil || d.ID != pair.Domain {
			return fmt.Errorf("%w: %s lacks configured vPC domain %d", ErrConflict, name, pair.Domain)
		}
		me, them := pair.Member(name)
		self, _ := r.Switch(me.Switch)
		peer, _ := r.Switch(them.Switch)
		source, dest := target.KeepaliveEndpoints()
		if dest != peerAddress(them.Keepalive, peer.Mgmt) || source != peerAddress(me.Keepalive, self.Mgmt) {
			return fmt.Errorf("%w: %s vPC keepalive does not identify %s", ErrConflict, name, peer.Name)
		}
		if pair.PeerLink == fabric.PeerLinkVirtual {
			if d.VirtualPeerLink != peerAddress(them.PeerLinkSource, peer.RouterID) ||
				(d.VirtualPeerLinkSource != "" && d.VirtualPeerLinkSource != peerAddress(me.PeerLinkSource, self.RouterID)) {
				return fmt.Errorf("%w: %s virtual peer-link does not identify %s", ErrConflict, name, peer.Name)
			}
		} else if !physicalPeerLinkMatches(cfg, pair.PortChannel, me.PeerLinkPorts) || d.VirtualPeerLink != "" {
			return fmt.Errorf("%w: %s lacks the declared physical peer-link", ErrConflict, name)
		}
	}
	return nil
}

func physicalPeerLinkMatches(cfg *device.Config, group int, members []string) bool {
	if !cfg.Interfaces[fabric.PortChannelName(group)].PeerLink || len(members) == 0 {
		return false
	}
	expected := map[string]bool{}
	for _, m := range members {
		expected[fabric.CanonicalPort(m)] = true
	}
	for name, i := range cfg.Interfaces {
		if i.ChannelGroup != group {
			continue
		}
		if !expected[name] {
			return false
		}
		delete(expected, name)
	}
	return len(expected) == 0
}

func peerAddress(override, fallback fabric.Addr) string {
	if override.IsValid() {
		return override.String()
	}
	return fallback.String()
}

func (b assignmentBatch) bundleNumber(r *fabric.Region, names []string, requested int) (int, error) {
	var used set.Builder[uint16]
	collectPortChannels(&used, r, b.obs, names)
	for _, l := range r.Links {
		for _, end := range []fabric.LinkEnd{l.A, l.B} {
			if slices.Contains(names, end.Switch) {
				p, k := device.CanonicalInterface(end.Interface)
				if n := portNumber(p); k == device.KindPortChannel && n > 0 && n <= 4096 {
					used.Add(uint16(n), uint16(n))
				}
			}
		}
	}
	pool := portChannelPool(r)
	if requested > 0 {
		n := uint16(requested) // previously checked by AccessLink.attachment
		if used.Build().Contains(n) || !pool.Contains(n) {
			return 0, fmt.Errorf("%w: port-channel %d unavailable on %s", ErrInUse, requested, strings.Join(names, ","))
		}
		return requested, nil
	}
	for key := range b.reserved {
		if n := portNumber(key.port); n > 0 && n <= 4096 && slices.Contains(names, key.sw) {
			used.Add(uint16(n), uint16(n))
		}
	}
	n, err := numbering.Lowest(pool, used.Build())
	return int(n), err
}
