package observation

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/netops/evidence"
)

// EndpointQuery selects either a MAC or an address prefix. Optional scoping
// fields must be supported by the observed device's own evidence.
type EndpointQuery struct {
	MAC    fabric.MAC
	Prefix netip.Prefix
	Region string
	VLAN   fabric.VLAN
	VNI    fabric.VNI
	VRF    string
}

// Location is one source row and one next hop. PeerLearned is never local.
// Bundle and Members describe active aggregation when the table is complete.
type Location struct {
	Device                       device.Identity
	Source, PortSource           evidence.Dimension
	Status                       evidence.Status
	MAC                          fabric.MAC
	IP, Remote                   netip.Addr
	VLAN                         fabric.VLAN
	VNI                          fabric.VNI
	VRF, Port, Bundle            string
	Members                      []string
	Local, PeerLearned, Conflict bool
	Owners                       []string
}

// BridgeDomain is a local forwarding domain. A conflict leaves the VNI
// and VRF unset, preserving neither conflicting claim as authoritative.
type BridgeDomain struct {
	VNI      fabric.VNI
	VRF      string
	Conflict bool
}

// BridgeDomains reconciles configured VLANs and the live NVE table.
func BridgeDomains(sw *device.Switch) map[fabric.VLAN]BridgeDomain {
	out := map[fabric.VLAN]BridgeDomain{}
	if sw == nil {
		return out
	}
	var overlay Overlay
	scopes := overlay.segments(sw, map[evidence.Dimension]Evidence{
		device.DimConfig:  {Status: sw.Coverage.Status(device.DimConfig)},
		device.DimNVEVNIs: {Status: sw.Coverage.Status(device.DimNVEVNIs)},
	})
	for vlan, domain := range scopes {
		out[fabric.VLAN(vlan)] = BridgeDomain{VNI: fabric.VNI(domain.VNI), VRF: domain.VRF, Conflict: domain.conflict}
	}
	return out
}

// MissingEvidence records the scope and coverage of an unavailable table.
type MissingEvidence struct {
	Device    device.Identity
	Dimension evidence.Dimension
	Status    evidence.Status
}

// Locations separates matching observations from incomplete coverage.
// An empty result with missing tables cannot establish absence.
type Locations struct {
	Matches []Location
	Missing []MissingEvidence
}

// Locate builds one forwarding index per region. Callers can include switches
// with identity alone to report entirely missing observations.
func Locate(ctx context.Context, switches []*device.Switch, q EndpointQuery) (Locations, error) {
	if err := ctx.Err(); err != nil {
		return Locations{}, err
	}
	if (q.MAC != "") == q.Prefix.IsValid() || q.VLAN != 0 && !q.VLAN.Valid() || q.VNI != 0 && !q.VNI.Valid() {
		return Locations{}, errors.New("observation: invalid endpoint query")
	}
	if q.MAC != "" {
		mac, err := fabric.ParseMAC(string(q.MAC))
		if err != nil {
			return Locations{}, err
		}
		q.MAC = mac
	} else if q.Prefix.Addr().Is4In6() && q.Prefix.Bits() >= 96 {
		q.Prefix = netip.PrefixFrom(q.Prefix.Addr().Unmap(), q.Prefix.Bits()-96)
	}
	regions := map[string][]*device.Switch{}
	for _, sw := range switches {
		if sw == nil || sw.Region == "" || !sw.Mgmt.IsGlobalUnicast() {
			return Locations{}, errors.New("observation: endpoint identity is missing")
		}
		if q.Region == "" || q.Region == sw.Region {
			regions[sw.Region] = append(regions[sw.Region], sw)
		}
	}
	var out Locations
	for _, name := range slices.Sorted(maps.Keys(regions)) {
		if err := out.locateRegion(ctx, name, regions[name], q); err != nil {
			return Locations{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return Locations{}, err
	}
	return out, nil
}

// Avoid indexing facts retained for diagnostics when their table is unavailable.
func indexableSwitch(sw *device.Switch, key string) device.Switch {
	indexed := *sw
	indexed.Name = key
	if !sw.Configured() {
		indexed.Config = nil
	}
	if !sw.Coverage.Status(device.DimMACs).Usable() {
		indexed.State.MACs = nil
	}
	if !sw.Coverage.Status(device.DimL2Routes).Usable() {
		indexed.State.L2Routes = nil
	}
	if !sw.Coverage.Status(device.DimMACIPs).Usable() {
		indexed.State.MACIPs = nil
	}
	return indexed
}

func (out *Locations) locateRegion(ctx context.Context, name string, switches []*device.Switch, q EndpointQuery) error {
	originals := make(map[string]*device.Switch, len(switches))
	region := endpoint.Region{Name: name}
	scopes := map[string]map[fabric.VLAN]BridgeDomain{}
	for _, sw := range switches {
		key := sw.Mgmt.Unmap().String()
		if originals[key] != nil {
			return errors.New("observation: duplicate regional management address")
		}
		originals[key] = sw
	}
	for _, key := range slices.Sorted(maps.Keys(originals)) {
		sw := originals[key]
		indexed := indexableSwitch(sw, key)
		region.Switches = append(region.Switches, &indexed)
		scopes[key] = BridgeDomains(&indexed)
		for _, dim := range []evidence.Dimension{device.DimConfig, device.DimNVEVNIs, device.DimMACs, device.DimL2Routes, device.DimMACIPs, device.DimPortChannels} {
			if !sw.Has(dim) {
				out.Missing = append(out.Missing, MissingEvidence{sw.Identity, dim, sw.Coverage.Status(dim)})
			}
		}
	}
	region.Peers = observedPeers(region.Switches)
	start := len(out.Matches)
	disputed := map[string]bool{}
	for _, raw := range endpoint.Observations(region, q.MAC, q.Prefix) {
		if err := ctx.Err(); err != nil {
			return err
		}
		sw := originals[raw.Switch]
		l := locationOf(sw, raw, scopes[raw.Switch][raw.VLAN])
		if q.VLAN != 0 && q.VLAN != l.VLAN || q.VNI != 0 && q.VNI != l.VNI || q.VRF != "" && q.VRF != l.VRF {
			if l.Conflict && l.VNI == 0 && !disputed[raw.Switch] {
				disputed[raw.Switch] = true
				out.Missing = append(out.Missing, MissingEvidence{sw.Identity, device.DimNVEVNIs, evidence.StatusPartial})
			}
			continue
		}
		out.Matches = append(out.Matches, l)
	}
	markPortConflicts(out.Matches[start:])
	return nil
}

// Distinct local ports in one VLAN cannot both prove the location of a MAC.
// A member and its active bundle, however, describe the same attachment.
func markPortConflicts(rows []Location) {
	type key struct {
		host netip.Addr
		vlan fabric.VLAN
		mac  fabric.MAC
	}
	ports := map[key]string{}
	for i := range rows {
		l := &rows[i]
		if !l.Local || l.Port == "" {
			continue
		}
		port := l.Port
		if l.Bundle != "" {
			port = l.Bundle
		}
		k := key{l.Device.Mgmt, l.VLAN, l.MAC}
		if old, ok := ports[k]; ok && port != old {
			ports[k] = ""
		} else {
			ports[k] = port
		}
	}
	for i := range rows {
		l := &rows[i]
		if port, ok := ports[key{l.Device.Mgmt, l.VLAN, l.MAC}]; ok && port == "" && l.Local {
			l.Status, l.Conflict = evidence.StatusPartial, true
		}
	}
}

func locationOf(sw *device.Switch, raw endpoint.Location, domain BridgeDomain) Location {
	l := Location{Device: sw.Identity, Source: raw.Source, PortSource: raw.PortSource, Status: sw.Coverage.Status(raw.Source),
		MAC: raw.MAC, VLAN: raw.VLAN, VNI: raw.VNI, Port: raw.Port, PeerLearned: raw.PeerLearned, Local: raw.Local, Owners: slices.Clone(raw.Owners)}
	l.IP, _ = netip.ParseAddr(raw.IP)
	l.IP = l.IP.Unmap()
	l.Remote, _ = netip.ParseAddr(raw.VTEP)
	if raw.PortSource != "" && !sw.Has(raw.PortSource) {
		l.Status = evidence.StatusPartial
	}
	l.VNI, l.VRF, l.Conflict = domain.VNI, domain.VRF, domain.Conflict
	l.Conflict = l.Conflict || strings.Contains(raw.Flags, "Dup") || strings.Contains(raw.Flags, "PF")
	if l.Conflict {
		l.Status = evidence.StatusPartial
	}
	if l.Local && l.Port != "" && sw.Has(device.DimPortChannels) {
		l.resolveBundle(sw.State.PortChannels)
	}
	return l
}

func (l *Location) resolveBundle(bundles []device.PortChannel) {
	for _, b := range bundles {
		if !b.Up {
			continue
		}
		bundle, _ := device.CanonicalInterface(b.Name)
		var members []string
		for _, m := range b.Members {
			if m.Bundled {
				port, _ := device.CanonicalInterface(m.Port)
				members = append(members, port)
			}
		}
		if l.Port == bundle || slices.Contains(members, l.Port) {
			if l.Bundle != "" {
				l.Bundle, l.Members, l.Conflict, l.Status = "", nil, true, evidence.StatusPartial
				return
			}
			l.Bundle, l.Members = bundle, members
			slices.SortFunc(l.Members, device.ComparePorts)
		}
	}
}

// A domain number can be reused by multiple vPC pairs. Associate only a
// unique reciprocal pair of keepalive endpoints within the same region.
func observedPeers(switches []*device.Switch) map[string]string {
	type key struct {
		domain       int
		source, dest string
	}
	owners := map[key]string{}
	for _, sw := range switches {
		src, dst := sw.KeepaliveEndpoints()
		if src == "" || dst == "" || src == dst || sw.Config.VPC.ID <= 0 {
			continue
		}
		k := key{sw.Config.VPC.ID, src, dst}
		if _, exists := owners[k]; exists {
			owners[k] = ""
		} else {
			owners[k] = sw.Name
		}
	}
	peers := map[string]string{}
	for k, owner := range owners {
		if peer := owners[key{k.domain, k.dest, k.source}]; owner != "" && peer != "" {
			peers[owner] = peer
		}
	}
	return peers
}
