package operator

import (
	"context"
	"errors"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/endpoint"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/reach"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

// PathMember identifies an original device and its last captured command time.
type PathMember = evidence.ObservedDevice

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
	DBPath               string
	CollectionID         string
	Source               string
	Destination          string
	SrcRegion, DstRegion string
	SrcVLAN, DstVLAN     fabric.VLAN
	SrcVNI, DstVNI       fabric.VNI
	SrcVRF               string
	DstVRF               string
	Selector             device.Selector
}

// TraceCollection derives both endpoints and their forwarding evidence from the pinned captures.
func TraceCollection(ctx context.Context, req TraceCollectionRequest) (CollectionPath, error) {
	result := CollectionPath{
		Status: "partial", Trace: pathTrace(reach.Trace{}), CollectionID: req.CollectionID,
		Members: []PathMember{}, Evidence: []string{}, Issues: []evidence.CollectionGap{},
	}
	src := endpoint.Scope{Region: req.SrcRegion, VRF: req.SrcVRF, VLAN: req.SrcVLAN, VNI: req.SrcVNI}
	dst := endpoint.Scope{Region: req.DstRegion, VRF: req.DstVRF, VLAN: req.DstVLAN, VNI: req.DstVNI}
	for _, sc := range []endpoint.Scope{src, dst} {
		if sc.VLAN != 0 && !sc.VLAN.Valid() || sc.VNI != 0 && !sc.VNI.Valid() {
			return result, fabric.ErrInvalid
		}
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
		if err := ctx.Err(); err != nil {
			return result, err
		}
		result.addMember(m)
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
	result.SourceCandidates = pathCandidates(engine.CandidatesIn(req.Source, src))
	result.DestinationCandidates = pathCandidates(engine.CandidatesIn(req.Destination, dst))
	trace, err := engine.TraceIn(req.Source, req.Destination, src, dst)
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

func (result *CollectionPath) addMember(m environment.Member) {
	member := pathMember(result.CollectionID, m)
	result.Members = append(result.Members, member)
	result.Evidence = append(result.Evidence, member.Evidence...)
	if member.FirstObservedAt.IsZero() {
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "path_evidence_time_unavailable", DeviceKey: member.DeviceKey})
	}
	if inventory.DegradedReceipt(&m.Receipt) || m.Capture.Empty() {
		result.Issues = append(result.Issues, evidence.CollectionGap{Code: "member_incomplete", DeviceKey: m.Receipt.DeviceKey()})
	}
}

func pathMember(id string, m environment.Member) PathMember {
	probes := nxos.Probes()
	commands := make([]string, len(probes))
	for i, probe := range probes {
		commands[i] = probe.Command
	}
	return m.Observations(id, commands)
}
