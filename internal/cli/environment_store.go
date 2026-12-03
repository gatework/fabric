package cli

import (
	"context"
	"errors"
	"io/fs"
	"iter"
	"net/netip"
	"path/filepath"
	"time"

	nsnapshot "github.com/gatework/netops/store/snapshot"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	nd "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/environment"
)

type observeDevice = func(context.Context, nd.Device) (workflow.Observation, error)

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
	return func(ctx context.Context, d nd.Device) (workflow.Observation, error) {
		m, ok := byKey[cache.DeviceKey(d, d.Labels["view"])]
		if !ok {
			return legacy(ctx, d)
		}
		ob, err := workflow.ReadObservation(ctx, d, dims, m, nil, cache.Policy{Mode: cache.ModeOffline, DefaultTTL: profile.RuntimeTTL, TTL: map[evidence.Dimension]time.Duration{device.DimConfig: profile.ConfigTTL}})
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

func projectLocations(ctx context.Context, id string, m *environment.Member) {
	for pos, o := range m.Capture.Outputs {
		if !o.OK() || o.RecordedAt.IsZero() {
			continue
		}
		sw := &device.Switch{}
		var dim evidence.Dimension
		switch o.Command {
		case "show mac address-table":
			dim = device.DimMACs
		case "show l2route evpn mac-ip all":
			dim = device.DimMACIPs
		default:
			continue
		}
		nxos.Observe(ctx, sw, dim, nxos.Text(ctx, o))
		if !sw.Coverage.Status(dim).Usable() {
			continue
		}
		loc := environment.Location{DeviceKey: m.Receipt.DeviceKey(), ObservationID: environment.ObservationID(id, m.Receipt.DeviceKey(), pos), ObservedAt: o.RecordedAt}
		for _, row := range sw.State.MACs {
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
		for _, row := range sw.State.MACIPs {
			if row.IP == "" || row.MAC == "" {
				continue
			}
			loc.Subject, loc.Location, loc.Kind = row.IP, string(row.MAC), "evpn_mac_ip"
			m.Locations = append(m.Locations, loc)
		}
	}
}

func fabricMembers(ctx context.Context, id, root string, rows []workflow.CollectResult) iter.Seq2[environment.Member, error] {
	return func(yield func(environment.Member, error) bool) {
		for _, r := range rows {
			var raw capture.Capture
			if r.Commands > 0 {
				var err error
				raw, err = nsnapshot.ReadDir(ctx, filepath.Join(root, r.Mgmt))
				if err != nil {
					yield(environment.Member{}, err)
					return
				}
			}
			m, err := environment.AttestedMember(r.Receipt, raw)
			if err == nil {
				projectLocations(ctx, id, &m)
			}
			if !yield(m, err) || err != nil {
				return
			}
		}
	}
}
