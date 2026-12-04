package operator

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/fabric/endpoint"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/reach"
	"github.com/gatework/fabric/topology"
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
	SourceCandidates      endpoint.Result          `json:"source_candidates"`
	DestinationCandidates endpoint.Result          `json:"destination_candidates"`
	Members               []PathMember             `json:"members"`
	Status                string                   `json:"status"`
	CollectionID          string                   `json:"collection_id"`
	Trace                 reach.Trace              `json:"trace"`
	Evidence              []string                 `json:"evidence"`
	Issues                []evidence.CollectionGap `json:"issues"`
}

// TraceCollection derives both endpoints and their forwarding evidence from the pinned captures.
func TraceCollection(ctx context.Context, dbPath, collectionID, source, destination, srcVRF, dstVRF string, selector device.Selector) (CollectionPath, error) {
	result := CollectionPath{Status: "partial", CollectionID: collectionID, Evidence: []string{}, Issues: []evidence.CollectionGap{}}
	members, err := environment.CollectionMembers(ctx, dbPath, "fabric", collectionID, selector)
	if errors.Is(err, environment.ErrReplayUnavailable) {
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "private_evidence_unavailable"})
		return result, nil
	}
	if err != nil {
		return result, err
	}
	rows := make([]batch.Result[workflow.Observation], 0, len(members))
	for _, m := range members {
		member := pathMember(collectionID, m)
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
		rows = append(rows, batch.Result[workflow.Observation]{Device: m.Device, Value: workflow.Observation{Capture: m.Capture}})
	}
	fleet := workflow.LiveFleet(ctx, nil, 24, rows, false)
	for i, m := range result.Members {
		for _, sw := range fleet.Switches {
			if sw.Mgmt.String() == m.Management {
				result.Members[i].Name = sw.Name
				break
			}
		}
	}
	if len(fleet.Switches) == 0 {
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "no_configured_switches"})
		return result, ctx.Err()
	}
	engine := workflow.PathFabric(fleet)
	result.SourceCandidates = engine.Candidates(source, srcVRF)
	result.DestinationCandidates = engine.Candidates(destination, dstVRF)
	result.Trace, err = engine.TraceScoped(source, destination, srcVRF, dstVRF)
	switch {
	case errors.Is(err, reach.ErrAmbiguous):
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "endpoint_ambiguous"})
	case errors.Is(err, reach.ErrIncomplete), errors.Is(err, reach.ErrNotFound):
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "endpoint_unconfirmed"})
	case err != nil:
		return result, err
	case result.Trace.Verdict == topology.VerdictFail:
		result.Status = "findings"
	case result.Trace.Verdict == topology.VerdictOK && len(result.Issues) == 0:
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
