package cli

import (
	"context"
	"encoding/json"

	"iter"

	"path/filepath"

	"github.com/gatework/fabric/adapter/snapshot"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/observation"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"

	"github.com/gatework/netops/v2/store/environment"
	wire "github.com/gatework/netparse/observation"
)

func projectionScopes(p wire.Projection) map[int]wire.Scope {
	// A scope is usable only when the projection proved it on this member.
	scopes := map[int]wire.Scope{}
	for _, b := range p.Snapshot.Bindings {
		if !b.Status.Complete() || b.VLAN == 0 {
			continue
		}
		if old, ok := scopes[b.VLAN]; ok && old != b.Scope {
			scopes[b.VLAN] = wire.Scope{}
			continue
		}
		scopes[b.VLAN] = b.Scope
	}
	return scopes
}

func projectLocations(id string, m *environment.Member, p wire.Projection, state device.State) {
	scopes := projectionScopes(p)
	for _, e := range p.Snapshot.Evidence {
		if !e.Status.Usable() || e.At.IsZero() || p.Steps[e.Dimension] < 1 {
			continue
		}
		pos := p.Steps[e.Dimension] - 1
		loc := environment.Location{Region: m.Device.Site, DeviceKey: m.Receipt.DeviceKey(), ObservationID: environment.ObservationID(id, m.Receipt.DeviceKey(), pos), ObservedAt: e.At}
		switch e.Dimension {
		case device.DimMACs:
			projectMACs(m, loc, scopes, state.MACs)
		case device.DimMACIPs:
			for _, row := range state.MACIPs {
				if row.IP == "" || row.MAC == "" {
					continue
				}
				vlan, _ := fabric.ParseVLAN(row.Topology)
				scope := scopes[int(vlan)]
				loc.VRF, loc.VNI = scope.VRF, uint32(scope.VNI)
				loc.Subject, loc.Location, loc.Kind = row.IP, string(row.MAC), "evpn_mac_ip"
				m.Locations = append(m.Locations, loc)
			}
		}
	}
}

func projectMACs(m *environment.Member, loc environment.Location, scopes map[int]wire.Scope, rows []device.MACEntry) {
	for _, row := range rows {
		if row.MAC == "" || row.Port == "" && row.RemoteVTEP == "" {
			continue
		}
		scope := scopes[int(row.VLAN)]
		loc.VRF, loc.VNI = scope.VRF, uint32(scope.VNI)
		loc.Subject, loc.Location, loc.Kind = string(row.MAC), row.Port, "mac_forwarding_port"
		if row.RemoteVTEP != "" {
			loc.Kind, loc.Location = "evpn_remote_vtep", row.RemoteVTEP
		}
		if row.PeerLearned {
			loc.Kind = "vpc_peer_port"
		}
		m.Locations = append(m.Locations, loc)
	}
}

func fabricMembers(ctx context.Context, id, root string, rows []inventory.CollectResult) iter.Seq2[environment.Member, error] {
	return func(yield func(environment.Member, error) bool) {
		for _, r := range rows {
			var raw capture.Capture
			if r.Commands > 0 {
				var err error
				raw, err = snapshot.ReadCapture(ctx, filepath.Join(root, r.Mgmt), nil)
				if err != nil {
					yield(environment.Member{}, err)
					return
				}
			}
			m, err := environment.AttestedMember(r.Receipt, raw)
			if err == nil {
				err = projectMember(ctx, id, &m)
			}
			if !yield(m, err) || err != nil {
				return
			}
		}
	}
}

func projectMember(ctx context.Context, id string, m *environment.Member) error {
	p, state, err := observation.ProjectTables(ctx, m.Capture)
	if err != nil {
		return err
	}
	// The conditional NX-OS procedure attests every issued command under
	// a single dimension. Bind each fact to the exact command it decoded.
	proofs, err := environment.MatchCommands(m.Receipt, m.Capture)
	if err != nil {
		return err
	}
	for _, e := range p.Snapshot.Evidence {
		if n := p.Steps[e.Dimension]; n > 0 {
			dim := cache.SummarizeCommands(e.Dimension, []cache.CommandReceipt{proofs[n-1]})
			dim.Status = e.Status
			m.Receipt.Dimensions = append(m.Receipt.Dimensions, dim)
		}
	}
	projectLocations(id, m, p, state)
	m.Projection, err = json.Marshal(p)
	return err
}
