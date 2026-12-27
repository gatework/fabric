package observation

import (
	"context"
	"errors"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/iface"
	wire "github.com/gatework/netparse/observation"
)

func fabricEvidence(e Evidence) wire.Evidence {
	return wire.Evidence{Device: e.Device, Dimension: e.Dimension, Status: e.Status, At: e.At}
}

// Project creates a versioned handoff from the same observations as ProjectOverlay.
// Positions refer to the original capture, including unrelated and repeated steps.
func Project(ctx context.Context, c capture.Capture) (wire.Projection, error) {
	p, _, err := ProjectTables(ctx, c)
	return p, err
}

// ProjectTables additionally returns the decoded tables used by the public
// location index. A later failed read supersedes all earlier successful rows.
func ProjectTables(ctx context.Context, c capture.Capture) (wire.Projection, device.State, error) {
	p, sw, err := ProjectSwitch(ctx, c)
	if err != nil {
		return wire.Projection{}, device.State{}, err
	}
	return p, sw.State, nil
}

// ProjectSwitch returns the already parsed overlay for private domain indexing.
// The caller may add further receipt-bound observations before publishing it.
func ProjectSwitch(ctx context.Context, c capture.Capture) (wire.Projection, *device.Switch, error) {
	if !c.Host.IsValid() {
		return wire.Projection{}, nil, errors.New("fabric: missing projection identity")
	}
	sw := &device.Switch{Mgmt: c.Host}
	facts, err := projectOverlay(ctx, c, sw)
	if err != nil {
		return wire.Projection{}, nil, err
	}
	s := wire.Snapshot{Kind: wire.Fabric}
	steps := make(map[evidence.Dimension]int)
	for i, o := range c.Outputs {
		if IsOverlayCommand(o.Command) {
			dim, _ := nxos.Dimension(o.Command)
			steps[dim] = i + 1
		}
	}
	var absent []evidence.Dimension
	for _, e := range facts.Evidence {
		s.Evidence = append(s.Evidence, fabricEvidence(e))
		if e.Absent {
			absent = append(absent, e.Dimension)
		}
	}
	if v := facts.VTEP; v != nil {
		out := wire.VTEP{Evidence: fabricEvidence(v.Evidence), Primary: v.Primary, Address: v.Address, Domain: v.Domain, PeerOK: v.PeerOK, VPCAt: v.VPCAt}
		for _, m := range v.Members {
			out.Members = append(out.Members, wire.VPCMember{ID: m.ID, Port: m.Port})
		}
		s.VTEPs = append(s.VTEPs, out)
	}
	for _, p := range facts.Peers {
		s.Peers = append(s.Peers, wire.Peer{Evidence: fabricEvidence(p.Evidence), Address: p.Address, State: p.State})
	}
	scope := func(sc Scope) wire.Scope {
		return wire.Scope{VLAN: sc.VLAN, VNI: sc.VNI, VRF: sc.VRF}
	}
	for _, v := range facts.Segments {
		s.Segments = append(s.Segments, wire.Segment{Evidence: fabricEvidence(v.Evidence), Scope: scope(v.Scope), Layer: v.Layer, State: v.State})
	}
	for _, b := range facts.Bindings {
		m, ok := iface.ParseMAC(b.MAC)
		if !ok || m == (iface.MAC{}) || m[0]&1 != 0 {
			continue
		}
		s.Bindings = append(s.Bindings, wire.Binding{
			Evidence: fabricEvidence(b.Evidence), Scope: scope(b.Scope), VNIAt: b.VNIAt, VRFAt: b.VRFAt,
			MAC: m.String(), IP: b.IP, Port: b.Port, Remote: b.Remote, Local: b.Local,
			Producer: b.Producer, Flags: b.Flags, Sequence: b.Sequence,
		})
	}
	if err := ctx.Err(); err != nil {
		return wire.Projection{}, nil, err
	}
	return wire.NewProjection(s, steps, absent), sw, nil
}
