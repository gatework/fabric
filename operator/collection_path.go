package operator

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/fabric/internal/assure"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/reach"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/environment"
)

// PathMember identifies an original device and its last captured command time.
type PathMember struct {
	FirstObservedAt time.Time `json:"first_observed_at"`
	Evidence        []string  `json:"evidence"`
	DeviceKey       string    `json:"device_key"`
	Name            string    `json:"name"`
	Management      string    `json:"management"`
	ObservedAt      time.Time `json:"observed_at"`
}

// CollectionPath is a forwarding assessment tied to one historical environment collection.
type CollectionPath struct {
	SourceCandidates      PathCandidates           `json:"source_candidates"`
	DestinationCandidates PathCandidates           `json:"destination_candidates"`
	Members               []PathMember             `json:"members"`
	Status                string                   `json:"status"`
	CollectionID          string                   `json:"collection_id"`
	Trace                 PathTrace                `json:"trace"`
	Evidence              []string                 `json:"evidence"`
	Issues                []evidence.CollectionGap `json:"issues"`
}

// TraceCollectionRequest pins both endpoint queries and the device selection
// to one archived Fabric collection.
type TraceCollectionRequest struct {
	DBPath       string
	CollectionID string
	Source       string
	Destination  string
	SrcVRF       string
	DstVRF       string
	Selector     device.Selector
}

// TraceCollection derives both endpoints and their forwarding evidence from the pinned captures.
func TraceCollection(ctx context.Context, req TraceCollectionRequest) (CollectionPath, error) {
	result := CollectionPath{
		Status: "partial", Trace: pathTrace(reach.Trace{}), CollectionID: req.CollectionID,
		Members: []PathMember{}, Evidence: []string{}, Issues: []evidence.CollectionGap{},
	}
	members, err := environment.CollectionMembers(ctx, req.DBPath, "fabric", req.CollectionID, req.Selector)
	if errors.Is(err, environment.ErrReplayUnavailable) {
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "private_evidence_unavailable"})
		return result, nil
	}
	if err != nil {
		return result, err
	}
	rows := make([]batch.Result[inventory.Observation], 0, len(members))
	for _, m := range members {
		member := pathMember(req.CollectionID, m)
		result.Members = append(result.Members, member)
		result.Evidence = append(result.Evidence, member.Evidence...)
		if member.FirstObservedAt.IsZero() {
			result.Issues = append(result.Issues, evidence.CollectionGap{Code: "path_evidence_time_unavailable", DeviceKey: member.DeviceKey})
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if m.Receipt.Failure != "" || m.Capture.Empty() {
			result.Issues = append(result.Issues, evidence.CollectionGap{Code: "member_incomplete", DeviceKey: m.Receipt.DeviceKey()})
		}
		rows = append(rows, batch.Result[inventory.Observation]{Device: m.Device, Value: inventory.Observation{Capture: m.Capture}})
	}
	fleet := inventory.LiveFleet(ctx, nil, 24, rows, false)
	byKey := fleet.ByKey()
	for i, m := range result.Members {
		if sw := byKey[m.Management]; sw != nil {
			result.Members[i].Name = sw.Name
		}
	}
	if len(fleet.Switches) == 0 {
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "no_configured_switches"})
		return result, ctx.Err()
	}
	engine := assure.PathFabric(fleet)
	result.SourceCandidates = pathCandidates(engine.Candidates(req.Source, req.SrcVRF))
	result.DestinationCandidates = pathCandidates(engine.Candidates(req.Destination, req.DstVRF))
	trace, err := engine.TraceScoped(req.Source, req.Destination, req.SrcVRF, req.DstVRF)
	result.Trace = pathTrace(trace)
	if trace.From.Switch != trace.To.Switch && len(engine.Audits) == 0 && (trace.Mode == reach.ModeBridged || trace.Mode == reach.ModeRouted) {
		// A replay cannot use the current intent as proof of historical uplinks.
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "topology_unavailable"})
	}
	switch {
	case errors.Is(err, reach.ErrAmbiguous):
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "endpoint_ambiguous"})
	case errors.Is(err, reach.ErrIncomplete), errors.Is(err, reach.ErrNotFound):
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "endpoint_unconfirmed"})
	case err != nil:
		return result, err
	case trace.Verdict == topology.VerdictFail:
		result.Status = "findings"
	case trace.Verdict == topology.VerdictOK && len(result.Issues) == 0:
		result.Status = "ok"
	default:
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "forwarding_unconfirmed"})
	}
	return result, ctx.Err()
}

func pathMember(id string, m environment.Member) PathMember {
	p := PathMember{DeviceKey: m.Receipt.DeviceKey(), Management: m.Device.Mgmt.String(), Name: m.Device.Name, Evidence: []string{}}
	relevant := map[string]bool{}
	for _, probe := range nxos.Probes() {
		relevant[probe.Command] = true
	}
	missingTime := false
	for i, o := range m.Capture.Outputs {
		if !relevant[o.Command] || !o.OK() {
			continue
		}
		p.Evidence = append(p.Evidence, environment.ObservationID(id, p.DeviceKey, i))
		at := o.RecordedAt
		if at.IsZero() {
			missingTime = true
			continue
		}
		if p.FirstObservedAt.IsZero() || at.Before(p.FirstObservedAt) {
			p.FirstObservedAt = at
		}
		if at.After(p.ObservedAt) {
			p.ObservedAt = at
		}
	}
	if missingTime {
		p.FirstObservedAt = time.Time{}
	}
	return p
}
