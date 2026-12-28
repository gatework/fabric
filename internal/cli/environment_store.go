package cli

import (
	"context"
	"encoding/json"
	"iter"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gatework/fabric/adapter/snapshot"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/app"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/parallel"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	ncli "github.com/gatework/netops/v2/cli"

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

// Prepare small, ordered groups outside the SQLite writer lock. Hold at
// most four live command captures even when collection fan-out is higher.
func fabricMembers(ctx context.Context, id, root string, rows []inventory.CollectResult, workers int, refs []app.ReferenceInfo) iter.Seq2[environment.Member, error] {
	width := max(1, min(workers, 4))
	return func(yield func(environment.Member, error) bool) {
		pinned := false
		var preparation time.Duration
		defer func() {
			ncli.OperationLogger(ctx).DebugContext(ctx, "collection preparation",
				slog.String("module", "fabric"), slog.Int("workers", width), slog.Int("targets", len(rows)),
				slog.Int64("parse_us", preparation.Microseconds()), slog.Bool("cancelled", ctx.Err() != nil))
		}()
		for group := range slices.Chunk(rows, width) {
			if err := ctx.Err(); err != nil {
				yield(environment.Member{}, err)
				return
			}
			at := time.Now()
			items, errs := parallel.Map(ctx, width, group, func(ctx context.Context, r inventory.CollectResult) (environment.Member, error) {
				var raw capture.Capture
				if r.Commands > 0 {
					var err error
					raw, err = snapshot.ReadCapture(ctx, filepath.Join(root, r.Mgmt), nil)
					if err != nil {
						return environment.Member{}, err
					}
				}
				m, proofs, err := environment.AttestCommands(r.Receipt, raw)
				if err == nil {
					err = projectMember(ctx, id, &m, proofs)
				}
				return m, err
			})
			preparation += time.Since(at)
			for i, m := range items {
				items[i] = environment.Member{}
				if !pinned {
					app.BindReferences(&m, refs)
					app.BindCollectionPlan(ctx, &m)
					pinned = true
				}
				if !yield(m, errs[i]) || errs[i] != nil {
					return
				}
			}
		}
	}
}

func projectMember(ctx context.Context, id string, m *environment.Member, proofs []cache.CommandReceipt) error {
	p, sw, err := observation.ProjectSwitch(ctx, m.Capture)
	if err != nil {
		return err
	}
	// The conditional NX-OS procedure attests every issued command under
	// a single dimension. Bind each fact to the exact command it decoded.
	for _, e := range p.Snapshot.Evidence {
		if n := p.Steps[e.Dimension]; n > 0 {
			dim := cache.SummarizeCommands(e.Dimension, []cache.CommandReceipt{proofs[n-1]})
			dim.Status = e.Status
			m.Receipt.Dimensions = append(m.Receipt.Dimensions, dim)
		}
	}
	// The cross-module overlay deliberately excludes underlay, interface and
	// routing tables. They still need independent receipts for fabric.current.
	remaining := make(map[evidence.Dimension]int)
	for i, o := range m.Capture.Outputs {
		if d, ok := nxos.Dimension(o.Command); ok && !observation.IsOverlayCommand(o.Command) {
			remaining[d] = i
		}
	}

	for _, probe := range nxos.Probes() {
		d := probe.Dimension
		i, ok := remaining[d]
		if !ok {
			continue
		}
		o := m.Capture.Outputs[i]
		dim := cache.SummarizeCommands(d, []cache.CommandReceipt{proofs[i]})
		if nxos.UsableOutput(o) {
			text := nxos.Text(ctx, o)
			nxos.Observe(ctx, sw, d, text)
			dim.Status = sw.Coverage.Status(d)
			if strings.TrimSpace(text) == "" && dim.Status.Complete() &&
				!(d == device.DimPortChannels && nxos.EmptyPortChannelTable(sw.Config) && sw.Config.MatchesIdentity(m.Device.Name, m.Device.Mgmt)) {
				dim.Status = evidence.StatusPartial
			}
		} else {
			dim.Status = evidence.StatusFailed
		}
		m.Receipt.Dimensions = append(m.Receipt.Dimensions, dim)
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	projectLocations(id, m, p, sw.State)
	app.IndexMember(m, sw, proofs)
	m.Projection, err = json.Marshal(p)
	return err
}
