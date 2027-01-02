package provision

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// AccessPortDimensions lists mandatory non-discovery tables. Discovery is
// an alternative requirement evaluated on the actual observation.
func AccessPortDimensions() []evidence.Dimension {
	return []evidence.Dimension{device.DimInterfaces, device.DimMACs, device.DimPortChannels}
}

var errMissingDiscovery = fmt.Errorf("%w: complete LLDP or CDP evidence required", ErrNotFound)
var errNeighborConflict = fmt.Errorf("%w: conflicting neighbor evidence", ErrConflict)

// CheckAccessPort verifies one physical target against its current configuration,
// link and MAC evidence. An idle port needs a known disconnected state and no
// reservations. Taking over a connected port requires a matching local MAC or
// neighbor; every supplied identity must match on the requested interface.
func CheckAccessPort(sw *device.Switch, port, expectedMAC, expectedNeighbor string) error {
	return ObserveAccessPorts(sw).Check(port, expectedMAC, expectedNeighbor)
}

// AccessPorts indexes one immutable switch observation for a batch of assignments.
type AccessPorts struct {
	sw        *device.Switch
	state     *device.PortIndex
	discovery device.Discovery
	parents   map[string]bool
}

// ObserveAccessPorts takes a read-only view of sw and indexes its port evidence.
func ObserveAccessPorts(sw *device.Switch) *AccessPorts {
	p := &AccessPorts{sw: sw, parents: map[string]bool{}}
	if sw == nil || sw.Config == nil {
		return p
	}
	p.state = sw.State.PortIndex()
	p.discovery = sw.Discovery()
	for name := range sw.Config.Interfaces {
		base, _, _ := strings.Cut(name, ".")
		if base != name {
			p.parents[base] = true
		}
		if strings.Count(base, "/") > 1 {
			i := strings.LastIndexByte(base, '/')
			p.parents[base[:i]] = true
		}
	}
	return p
}

// Check verifies that a named physical port is available or carries the expected endpoint.
func (p *AccessPorts) Check(port, expectedMAC, expectedNeighbor string) error {
	name, kind := device.CanonicalInterface(port)
	sw := p.sw
	if sw == nil || !sw.Configured() {
		return fmt.Errorf("%w: %s needs complete configuration", ErrNotFound, name)
	}
	for _, dim := range AccessPortDimensions() {
		if !sw.Has(dim) {
			return fmt.Errorf("%w: %s needs complete %s evidence", ErrNotFound, name, dim)
		}
	}
	if p.discovery.Source == "" {
		return fmt.Errorf("%w: %s", errMissingDiscovery, name)
	}
	if p.discovery.Conflicted(name) {
		return fmt.Errorf("%w: %s", errNeighborConflict, name)
	}
	i, ok := sw.Config.Interfaces[name]
	if kind != device.KindEthernet || !physicalPort(name) || !ok || i.Kind != device.KindEthernet {
		return fmt.Errorf("%w: %s %s is not an observed physical port", ErrNotFound, sw.Name, name)
	}
	if i.Infrastructure() || p.parents[name] {
		return fmt.Errorf("%w: %s %s has routed, infrastructure or unsupported configuration", ErrInUse, sw.Name, name)
	}
	st, ok := p.state.Port(name)
	if !ok || p.state.Member(name) {
		return fmt.Errorf("%w: %s %s has no independent physical link observation", ErrConflict, sw.Name, name)
	}
	if expectedMAC != "" || expectedNeighbor != "" {
		return matchEndpoint(sw, name, st, expectedMAC, expectedNeighbor)
	}
	if i.Reserved() {
		return fmt.Errorf("%w: %s %s is configured or reserved", ErrInUse, sw.Name, name)
	}
	if !st.Disconnected() || p.state.LearnedOn(name) != 0 || p.state.HasNeighbor(name) {
		return fmt.Errorf("%w: %s %s lacks positive idle evidence", ErrActive, sw.Name, name)
	}
	return nil
}

func physicalPort(name string) bool {
	parts := strings.Split(strings.TrimPrefix(name, "Ethernet"), "/")
	if len(parts) < 2 {
		return false
	}
	for _, n := range parts {
		if n == "" || strings.Trim(n, "0123456789") != "" {
			return false
		}
	}
	return true
}

func matchEndpoint(sw *device.Switch, port string, st device.InterfaceStatus, mac, neighbor string) error {
	if !st.Up || !strings.EqualFold(st.Status, "up") {
		return fmt.Errorf("%w: %s %s expected endpoint is not connected", ErrActive, sw.Name, port)
	}
	if mac != "" {
		want, err := fabric.ParseMAC(mac)
		if err != nil {
			return err
		}
		matched, dynamic := false, false
		for _, entry := range sw.State.MACs {
			local, _ := device.CanonicalInterface(entry.Port)
			if local != port || entry.RemoteVTEP != "" || entry.PeerLearned {
				continue
			}
			if entry.MAC != want {
				return fmt.Errorf("%w: %s %s learns another endpoint", ErrActive, sw.Name, port)
			}
			matched = true
			dynamic = dynamic || strings.EqualFold(entry.Type, "dynamic")
		}
		if !matched || !dynamic {
			return fmt.Errorf("%w: %s %s expected MAC absent", ErrActive, sw.Name, port)
		}
	}
	if neighbor == "" {
		return nil
	}
	return matchNeighbor(sw, port, neighbor)
}

func matchNeighbor(sw *device.Switch, port, neighbor string) error {
	if sw.Has(device.DimLLDP) {
		matched := false
		for _, n := range sw.State.LLDP {
			if local, _ := device.CanonicalInterface(n.LocalPort); local != port {
				continue
			}
			if !strings.EqualFold(n.SystemName, neighbor) {
				return fmt.Errorf("%w: %s %s has another neighbor", ErrActive, sw.Name, port)
			}
			matched = true
		}
		if matched {
			return nil
		}
	}
	if !sw.Has(device.DimCDP) {
		return fmt.Errorf("%w: %s needs complete neighbor evidence", ErrNotFound, sw.Name)
	}
	matched := false
	for _, n := range sw.State.Neighbors {
		if local, _ := device.CanonicalInterface(n.LocalPort); local != port {
			continue
		}
		if !strings.EqualFold(n.SystemName, neighbor) && !strings.EqualFold(n.DeviceID, neighbor) {
			return fmt.Errorf("%w: %s %s has another neighbor", ErrActive, sw.Name, port)
		}
		matched = true
	}
	if !matched {
		return fmt.Errorf("%w: %s %s expected neighbor absent", ErrActive, sw.Name, port)
	}
	return nil
}

func (b assignmentBatch) resolvePort(sw *device.Switch, m AccessMember, chosen map[jack]bool) (string, error) {
	idx := b.evidence[m.Switch]
	if idx == nil {
		idx = ObserveAccessPorts(sw)
		b.evidence[m.Switch] = idx
	}
	check := func(p string) error {
		if chosen[jack{m.Switch, p}] {
			return fmt.Errorf("%w: repeated port %s %s", ErrConflict, sw.Name, p)
		}
		if b.occupied[jack{m.Switch, p}] {
			return fmt.Errorf("%w: %s %s is reserved by the intent", ErrInUse, m.Switch, p)
		}
		return idx.Check(p, m.ExpectedMAC, m.ExpectedNeighbor)
	}
	if m.Port != "auto" {
		port, _ := device.CanonicalInterface(m.Port)
		return port, check(port)
	}
	if m.ExpectedMAC != "" || m.ExpectedNeighbor != "" {
		return "", fmt.Errorf("%w: expected endpoints require a named port", fabric.ErrInvalid)
	}
	if !sw.Has(device.DimInterfaces) || !sw.Has(device.DimMACs) || !sw.Has(device.DimPortChannels) {
		return "", fmt.Errorf("%w: %s needs complete interface, MAC and port-channel evidence", ErrNotFound, sw.Name)
	}
	candidates, ok := b.candidates[m.Switch]
	if !ok {
		candidates = slices.SortedFunc(maps.Keys(sw.Config.Interfaces), device.ComparePorts)
		b.candidates[m.Switch] = candidates
	}
	for b.cursor[m.Switch] < len(candidates) {
		port := candidates[b.cursor[m.Switch]]
		b.cursor[m.Switch]++
		if !b.reserved[jack{m.Switch, port}] && check(port) == nil {
			return port, nil
		}
	}
	return "", fmt.Errorf("%w: %s has no confirmed idle physical port", ErrNotFound, sw.Name)
}
