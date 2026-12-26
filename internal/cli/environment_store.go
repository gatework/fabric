package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"iter"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/gatework/fabric/adapter/snapshot"

	"github.com/gatework/fabric/device"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/observation"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	nd "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/environment"
	wire "github.com/gatework/netparse/observation"
)

type observeDevice = func(context.Context, nd.Device) (inventory.Observation, error)

func storedFleetReader(ctx context.Context, layout nboot.Env, profile nboot.Environment, targets []nd.Device, dims []evidence.Dimension, legacy observeDevice) (observeDevice, error) {
	path, err := environment.Path(layout.DataRoot(), layout.EnvironmentName(&profile))
	if err != nil {
		return nil, err
	}
	members, err := environment.CurrentMembers(ctx, path, "fabric", targets)
	if errors.Is(err, fs.ErrNotExist) {
		return legacy, nil
	}
	if err != nil {
		return nil, err
	}
	byKey := map[string]storedMember{}
	for _, m := range members {
		byKey[m.Receipt.DeviceKey()] = storedMember{m}
	}
	return func(ctx context.Context, d nd.Device) (inventory.Observation, error) {
		m, ok := byKey[cache.DeviceKey(d, d.Labels["view"])]
		if !ok {
			return legacy(ctx, d)
		}
		ob, err := inventory.ReadObservation(ctx, d, dims, m, nil, cache.Policy{Mode: cache.ModeOffline, DefaultTTL: profile.RuntimeTTL, TTL: map[evidence.Dimension]time.Duration{device.DimConfig: profile.ConfigTTL}})
		if m.Receipt.Failure != "" {
			ob.Freshness.Failure = m.Receipt.Failure
		}
		return ob, err
	}, nil
}

type storedMember struct{ environment.Member }

func (m storedMember) Load(ctx context.Context, host netip.Addr) (capture.Capture, bool, error) {
	return m.Capture, host == m.Device.Mgmt && !m.Capture.Empty(), ctx.Err()
}
func (m storedMember) Status(ctx context.Context, host netip.Addr) (cache.Status, bool, error) {
	return cache.Status{Receipt: &m.Receipt, Failure: m.Receipt.Failure}, host == m.Device.Mgmt, ctx.Err()
}
func (storedMember) Merge(context.Context, capture.Capture) (capture.Capture, error) {
	return capture.Capture{}, fs.ErrPermission
}
func (storedMember) SetStatus(context.Context, netip.Addr, cache.Status) error {
	return fs.ErrPermission
}

func projectLocations(id string, m *environment.Member, p wire.Projection, state device.State) {
	for _, e := range p.Snapshot.Evidence {
		if !e.Status.Usable() || e.At.IsZero() {
			continue
		}
		pos := p.Steps[e.Dimension] - 1
		loc := environment.Location{DeviceKey: m.Receipt.DeviceKey(), ObservationID: environment.ObservationID(id, m.Receipt.DeviceKey(), pos), ObservedAt: e.At}
		switch e.Dimension {
		case device.DimMACs:
			for _, row := range state.MACs {
				if row.MAC == "" || row.Port == "" {
					continue
				}
				loc.Subject, loc.Location, loc.Kind = string(row.MAC), row.Port, "mac_forwarding_port"
				if row.RemoteVTEP != "" {
					loc.Kind, loc.Location = "evpn_remote_vtep", row.RemoteVTEP
				}
				if row.PeerLearned {
					loc.Kind = "vpc_peer_port"
				}
				m.Locations = append(m.Locations, loc)
			}
		case device.DimMACIPs:
			for _, row := range state.MACIPs {
				if row.IP == "" || row.MAC == "" {
					continue
				}
				loc.Subject, loc.Location, loc.Kind = row.IP, string(row.MAC), "evpn_mac_ip"
				m.Locations = append(m.Locations, loc)
			}
		}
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
			proof := proofs[n-1]
			m.Receipt.Dimensions = append(m.Receipt.Dimensions, cache.DimensionReceipt{
				Dimension: e.Dimension, Status: e.Status, Source: proof.Source, ObservedAt: e.At, Commands: []cache.CommandReceipt{proof},
			})
		}
	}
	projectLocations(id, m, p, state)
	m.Projection, err = json.Marshal(p)
	return err
}
