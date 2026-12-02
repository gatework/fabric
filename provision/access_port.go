package provision

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// CheckAccessPort verifies one physical target against its current configuration,
// link and MAC evidence. An idle port needs a known disconnected state and no
// reservations. Taking over a connected port requires a matching local MAC or
// CDP neighbor; every supplied identity must match on the requested interface.
func CheckAccessPort(sw *device.Switch, port, expectedMAC, expectedNeighbor string) error {
	name, kind := device.CanonicalInterface(port)
	if sw == nil || !sw.Configured() || !sw.Has(device.DimInterfaces) || !sw.Has(device.DimMACs) {
		return fmt.Errorf("%w: %s needs complete configuration, interface and MAC evidence", ErrNotFound, name)
	}
	i, ok := sw.Config.Interfaces[name]
	if kind != device.KindEthernet || !physicalPort(name) || !ok || i.Kind != device.KindEthernet {
		return fmt.Errorf("%w: %s %s is not an observed physical port", ErrNotFound, sw.Name, name)
	}
	if i.Routed || len(i.Unsupported) > 0 || infrastructurePort(i) || hasChildInterface(sw.Config, name) {
		return fmt.Errorf("%w: %s %s has routed, infrastructure or unsupported configuration", ErrInUse, sw.Name, name)
	}
	st, ok := sw.State.Port(name)
	if !ok || st.PortChannel != 0 || runtimeMember(sw.State, name) {
		return fmt.Errorf("%w: %s %s has no independent physical link observation", ErrConflict, sw.Name, name)
	}
	if expectedMAC != "" || expectedNeighbor != "" {
		return matchEndpoint(sw, name, st, expectedMAC, expectedNeighbor)
	}
	switch {
	case i.Description != "" || i.ModeSet || i.Mode != fabric.PortAccess || i.AccessVLAN != 0 ||
		i.AllowedSet || i.TrunkAllowed != nil || i.NativeVLAN != 0 || i.MTU != 0 || i.STPPortType != "":
		return fmt.Errorf("%w: %s %s is configured or reserved", ErrInUse, sw.Name, name)
	case !disconnected(st) || sw.State.LearnedOn(name) != 0 || hasNeighbor(sw.State, name):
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

// A parent carrying subinterfaces or configured breakout lanes is already in use.
func hasChildInterface(cfg *device.Config, port string) bool {
	for name := range cfg.Interfaces {
		if strings.HasPrefix(name, port+".") || strings.HasPrefix(name, port+"/") {
			return true
		}
	}
	return false
}

func infrastructurePort(i device.Interface) bool {
	return i.ChannelGroup != 0 || i.PeerLink || i.VPC != 0 || i.VRF != "" || len(i.Addresses)+len(i.Secondary) != 0 ||
		i.OSPF != nil || i.Anycast || i.IPForward || i.NoRedirects || len(i.DHCPRelays) != 0 || i.ACLIn != "" || i.ACLOut != ""
}

func runtimeMember(st device.State, port string) bool {
	for _, pc := range st.PortChannels {
		for _, member := range pc.Members {
			if n, _ := device.CanonicalInterface(member.Port); n == port {
				return true
			}
		}
	}
	return false
}

func hasNeighbor(st device.State, port string) bool {
	return slices.ContainsFunc(st.Neighbors, func(n device.CDPNeighbor) bool {
		local, _ := device.CanonicalInterface(n.LocalPort)
		return local == port
	})
}

func disconnected(st device.InterfaceStatus) bool {
	if st.Up || !strings.EqualFold(st.Status, "down") {
		return false
	}
	switch strings.ToLower(st.Reason) {
	case "link not connected", "notconnect", "xcvr not inserted", "sfp not inserted":
		return true
	default:
		return false
	}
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
		matched := false
		for _, entry := range sw.State.MACs {
			local, _ := device.CanonicalInterface(entry.Port)
			if local != port || entry.RemoteVTEP != "" {
				continue
			}
			if entry.MAC != want {
				return fmt.Errorf("%w: %s %s learns another endpoint", ErrActive, sw.Name, port)
			}
			matched = true
		}
		if !matched {
			return fmt.Errorf("%w: %s %s expected MAC absent", ErrActive, sw.Name, port)
		}
	}
	if neighbor == "" {
		return nil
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

func (b assignmentBatch) resolvePort(r *fabric.Region, sw *device.Switch, m AccessMember, chosen map[jack]bool) (string, error) {
	check := func(p string) error {
		if chosen[jack{sw.Name, p}] {
			return fmt.Errorf("%w: repeated port %s %s", ErrConflict, sw.Name, p)
		}
		if err := portFree(r, b.obs, sw.Name, p); err != nil {
			return err
		}
		return CheckAccessPort(sw, p, m.ExpectedMAC, m.ExpectedNeighbor)
	}
	if m.Port != "auto" {
		port, _ := device.CanonicalInterface(m.Port)
		return port, check(port)
	}
	if m.ExpectedMAC != "" || m.ExpectedNeighbor != "" {
		return "", fmt.Errorf("%w: expected endpoints require a named port", fabric.ErrInvalid)
	}
	if !sw.Has(device.DimInterfaces) || !sw.Has(device.DimMACs) {
		return "", fmt.Errorf("%w: %s needs complete interface and MAC evidence", ErrNotFound, sw.Name)
	}
	for _, port := range slices.SortedFunc(maps.Keys(sw.Config.Interfaces), device.ComparePorts) {
		if !b.reserved[jack{sw.Name, port}] && check(port) == nil {
			return port, nil
		}
	}
	return "", fmt.Errorf("%w: %s has no confirmed idle physical port", ErrNotFound, sw.Name)
}
