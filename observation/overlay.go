// Package observation projects device captures into typed facts without performing I/O.
package observation

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

// Overlay contains the overlay facts of a single switch. A missing feature
// is distinguishable from an uncollected or failed observation.
type Overlay struct {
	Evidence []Evidence
	VTEP     *VTEP
	Peers    []Peer
	Segments []Segment
	Bindings []Binding
}

// Evidence retains the status and original time of one dimension.
// Absent is true only if complete configuration proves the feature absent.
type Evidence struct {
	Device    netip.Addr
	Dimension evidence.Dimension
	Status    evidence.Status
	At        time.Time
	Absent    bool
}

// VTEP identifies a switch's primary and shared addresses and active vPC members.
type VTEP struct {
	Evidence
	Primary, Address netip.Addr
	Domain           int
	PeerOK           bool
	VPCAt            time.Time
	Members          []VPCMember
}

// VPCMember is a verified, active and consistent local vPC member.
type VPCMember struct {
	ID   int
	Port string
}

// Peer describes a remote VTEP seen on the local NVE.
type Peer struct {
	Evidence
	Address netip.Addr
	State   string
}

// Scope maps a local VLAN to its bridge and routing domains.
type Scope struct {
	VLAN, VNI int
	VRF       string
}

// Segment describes a configured or observed L2 or L3 VNI.
type Segment struct {
	Evidence
	Scope
	Layer, State string
}

// Binding is one address and next hop. Multiple paths produce separate
// bindings. Peer-learned MACs do not establish local attachment.
type Binding struct {
	Evidence
	Scope
	VNIAt, VRFAt       time.Time
	MAC, Port          string
	IP, Remote         netip.Addr
	Local, PeerLearned bool
	Producer, Flags    string
	Sequence           int
}

var overlayProbes = slices.DeleteFunc(nxos.Probes(), func(p nxos.Probe) bool {
	switch p.Dimension {
	case device.DimConfig, device.DimNVEPeers, device.DimNVEVNIs, device.DimVPC,
		device.DimMACs, device.DimL2Routes, device.DimMACIPs:
		return false
	default:
		return true
	}
})

// IsOverlayCommand reports whether an original receipt feeds ProjectOverlay.
func IsOverlayCommand(command string) bool {
	return slices.ContainsFunc(overlayProbes, func(p nxos.Probe) bool { return p.Command == command })
}

// ProjectOverlay reads the last receipt for each dimension. Failures and
// partial answers remain visible in Evidence. Cancellation discards the result.
func ProjectOverlay(ctx context.Context, c capture.Capture) (Overlay, error) {
	return projectOverlay(ctx, c, &device.Switch{Mgmt: c.Host})
}

func projectOverlay(ctx context.Context, c capture.Capture, sw *device.Switch) (Overlay, error) {
	var out Overlay
	ev := make(map[evidence.Dimension]Evidence, len(overlayProbes))
	for _, p := range overlayProbes {
		if err := ctx.Err(); err != nil {
			return Overlay{}, err
		}
		o, exists := c.Output(p.Command)
		e := Evidence{Device: c.Host, Dimension: p.Dimension, At: o.RecordedAt.UTC(), Status: evidence.StatusNotRequested}
		switch {
		case !exists:
			e.Absent = sw.Configured() && nxos.Absent(sw.Config, p.Dimension)
		case !nxos.UsableOutput(o):
			e.Status = evidence.StatusFailed
		default:
			body := nxos.Text(ctx, o)
			nxos.Observe(ctx, sw, p.Dimension, body)
			e.Status = sw.Coverage.Status(p.Dimension)
			if strings.TrimSpace(body) == "" && e.Status.Complete() {
				e.Status = evidence.StatusPartial
			}
		}
		ev[p.Dimension] = e
		out.Evidence = append(out.Evidence, e)
	}
	out.project(sw, ev)
	if err := ctx.Err(); err != nil {
		return Overlay{}, err
	}
	return out, nil
}

func (o *Overlay) project(sw *device.Switch, ev map[evidence.Dimension]Evidence) {
	if sw.Configured() {
		v := &VTEP{Evidence: ev[device.DimConfig]}
		v.Primary, _ = sw.Config.PIPAddress()
		v.Address, _ = sw.Config.VTEPAddress()
		if status := sw.State.VPC; status != nil && ev[device.DimVPC].Status.Complete() {
			v.Domain, v.PeerOK, v.VPCAt = status.DomainID, status.PeerOK, ev[device.DimVPC].At
			v.Members = activeMembers(sw.Config, status)
		}
		if v.Primary.IsValid() || v.Address.IsValid() {
			o.VTEP = v
		}
	}
	for _, p := range sw.State.NVEPeers {
		if addr, err := netip.ParseAddr(p.Peer); err == nil {
			o.Peers = append(o.Peers, Peer{Evidence: ev[device.DimNVEPeers], Address: addr, State: p.State})
		}
	}
	scopes := o.segments(sw, ev)
	o.bindings(&sw.State, ev, scopes)
}

// A single healthy member cannot establish dual homing if the domain is
// inconsistent, or if the running configuration names a different bundle.
func activeMembers(cfg *device.Config, status *device.VPCStatus) []VPCMember {
	if status.DomainHealth(cfg) != device.VPCReady || status.MemberBindingHealth(cfg) != device.VPCReady {
		return nil
	}
	var members []VPCMember
	for _, m := range status.Members {
		if m.Forwarding() {
			port, _ := device.CanonicalInterface(m.Port)
			members = append(members, VPCMember{ID: m.ID, Port: port})
		}
	}
	return members
}

type bridgeDomain struct {
	Scope
	vniAt, vrfAt time.Time
	conflict     bool
}

// Preserve both claimed segments without inventing a domain for a conflicting binding.
func (base bridgeDomain) merge(sc Scope, at time.Time) bridgeDomain {
	if base.conflict || base.VNI != 0 && base.VNI != sc.VNI {
		return bridgeDomain{VLAN: sc.VLAN, conflict: true}
	}
	return bridgeDomain{Scope: sc, vniAt: at, vrfAt: base.vrfAt}
}

func (o *Overlay) configuredSegments(sw *device.Switch, ev map[evidence.Dimension]Evidence) map[int]bridgeDomain {
	scopes := map[int]bridgeDomain{}
	cfg := sw.Config
	config := ev[device.DimConfig]
	if sw.Configured() {
		routed := cfg.RoutedVLANs()
		for _, id := range slices.Sorted(maps.Keys(cfg.VLANs)) {
			if routed[id] != "" {
				continue
			}
			sc := Scope{VLAN: int(id), VNI: int(cfg.VLANs[id].VNI)}
			if svi, ok := cfg.Interfaces["Vlan"+id.String()]; ok {
				sc.VRF = svi.VRF
				if sc.VRF == "" {
					sc.VRF = "default"
				}
			}
			scopes[int(id)] = bridgeDomain{Scope: sc, vniAt: config.At, vrfAt: config.At}
			o.Segments = append(o.Segments, Segment{Evidence: config, Scope: sc, Layer: "L2"})
		}
		for _, vrf := range slices.Sorted(maps.Keys(cfg.VRFs)) {
			if vni := int(cfg.VRFs[vrf].VNI); vni > 0 {
				o.Segments = append(o.Segments, Segment{Evidence: config, VRF: vrf, VNI: vni, Layer: "L3"})
			}
		}
	}
	return scopes
}

func (o *Overlay) segments(sw *device.Switch, ev map[evidence.Dimension]Evidence) map[int]bridgeDomain {
	scopes := o.configuredSegments(sw, ev)
	nve := ev[device.DimNVEVNIs]
	for _, v := range sw.State.NVEVNIs {
		sc := Scope{VNI: int(v.VNI)}
		switch v.Layer {
		case "L2":
			vlan, err := fabric.ParseVLAN(v.Domain)
			if err != nil {
				continue
			}
			sc.VLAN = int(vlan)
			base := scopes[sc.VLAN]
			sc.VRF = base.VRF
			if vlan > 0 && nve.Status.Complete() {
				scopes[sc.VLAN] = base.merge(sc, nve.At)
				if scopes[sc.VLAN].conflict {
					sc.VRF = ""
				}
			}
		case "L3":
			sc.VRF = v.Domain
		}
		o.Segments = append(o.Segments, Segment{Evidence: nve, Scope: sc, Layer: v.Layer, State: v.State})
	}
	// A VNI cannot simultaneously identify two VLANs or an L2 and L3
	// domain on one device. Local VLAN numbers may differ between devices.
	isolateConflicts(scopes, o.Segments)
	return scopes
}

func isolateConflicts(scopes map[int]bridgeDomain, segments []Segment) {
	seen := map[int]int{}
	for _, seg := range segments {
		if seg.VNI == 0 || !seg.Status.Complete() || seg.Layer != "L2" && seg.Layer != "L3" {
			continue
		}
		old, ok := seen[seg.VNI]
		if !ok {
			seen[seg.VNI] = seg.VLAN
		} else if old != seg.VLAN {
			for _, vlan := range []int{old, seg.VLAN} {
				if vlan > 0 {
					scopes[vlan] = bridgeDomain{VLAN: vlan, conflict: true}
				}
			}
		}
	}
}

func (o *Overlay) bindings(st *device.State, ev map[evidence.Dimension]Evidence, scopes map[int]bridgeDomain) {
	binding := func(d evidence.Dimension, domain string, mac fabric.MAC) Binding {
		vlan, _ := fabric.ParseVLAN(domain)
		sc := scopes[int(vlan)]
		sc.VLAN = int(vlan)
		e := ev[d]
		if sc.conflict && e.Status.Complete() {
			e.Status = evidence.StatusPartial
		}
		return Binding{Evidence: e, Scope: sc.Scope, VNIAt: sc.vniAt, VRFAt: sc.vrfAt, MAC: string(mac)}
	}
	for _, r := range st.MACIPs {
		b := binding(device.DimMACIPs, r.Topology, r.MAC)
		b.IP, _ = netip.ParseAddr(r.IP)
		b.IP = b.IP.Unmap()
		b.Producer, b.Flags, b.Sequence = r.Producer, r.Flags, r.Sequence
		o.routes(b, r.NextHops)
	}
	for _, r := range st.L2Routes {
		b := binding(device.DimL2Routes, r.Topology, r.MAC)
		b.Producer, b.Flags, b.Sequence = r.Producer, r.Flags, r.Sequence
		o.routes(b, r.NextHops)
	}
	for _, m := range st.MACs {
		if !EndpointEntry(m) {
			continue
		}
		b := binding(device.DimMACs, m.VLAN.String(), m.MAC)
		b.Flags = m.Marker
		switch {
		case m.RemoteVTEP != "":
			b.Producer = "remote"
			b.Remote, _ = netip.ParseAddr(m.RemoteVTEP)
		case m.PeerLearned:
			b.PeerLearned = true
			b.Producer = "peer"
		case physicalOrBundle(m.Port):
			b.Local, b.Port, b.Producer = true, m.Port, "Local"
		default:
			continue
		}
		o.Bindings = append(o.Bindings, b)
	}
}

func (o *Overlay) routes(b Binding, hops []string) {
	b.Local = strings.EqualFold(b.Producer, "Local") || strings.EqualFold(b.Producer, "HMM")
	if len(hops) == 0 {
		o.Bindings = append(o.Bindings, b)
	}
	for _, h := range hops {
		row := b
		if addr, err := netip.ParseAddr(h); err == nil {
			row.Remote, row.Local = addr, false
		} else if b.Local && physicalOrBundle(h) {
			row.Port = h
		}
		o.Bindings = append(o.Bindings, row)
	}
}

func physicalOrBundle(name string) bool {
	_, kind := device.CanonicalInterface(name)
	return kind == device.KindEthernet || kind == device.KindPortChannel
}

// EndpointEntry rejects gateway, routed and supervisor entries. Remote and
// peer-learned rows are retained as evidence, never promoted to local access.
func EndpointEntry(m device.MACEntry) bool {
	return m.VLAN.Valid() && !strings.Contains(m.Marker, "G") && (m.RemoteVTEP != "" || m.PeerLearned || physicalOrBundle(m.Port))
}
