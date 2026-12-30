package app

import (
	"slices"

	"github.com/gatework/fabric/internal/maintenance"
	op "github.com/gatework/netops/v2/operator"
)

// AccessImpact lists independent observations, never inferred address pairs.
// Offset is the slice index for a port with more than one page of observations.
type AccessImpact struct {
	Attachment string   `json:"attachment"`
	Port       string   `json:"port"`
	VLANs      []int    `json:"vlans,omitempty"`
	MACs       []string `json:"macs,omitempty"`
	IPs        []string `json:"ips,omitempty"`
	More       bool     `json:"more,omitempty"`
	Offset     int      `json:"offset,omitempty"`
}

func (r *reader) recordImpact(report maintenance.Report) {
	if r.refreshGaps == nil {
		return
	}
	r.access = nil
	for _, group := range []struct {
		kind  string
		ports []maintenance.Port
	}{
		{"single_homed", report.SingleHomed}, {"dual_homed", report.DualHomed},
	} {
		for _, port := range group.ports {
			a := AccessImpact{Attachment: group.kind, Port: port.Name, VLANs: port.VLANs}
			if r.caller.Fields["ip"] {
				a.IPs = port.IPs
			}
			if r.caller.Fields["mac"] {
				a.MACs = port.MACs
			}
			r.access = append(r.access, a)
		}
	}
}

func windowSlice[T any](items []T, index, size int) []T {
	return slices.Clone(items[min(len(items), index*size):min(len(items), (index+1)*size)])
}

// Pages carry at most eight fragments. Long lists continue on the same port
// until every permitted observation is represented. Hidden fields affect
// neither the cursor nor the totals. AccessTotal counts ports, not fragments.
func (w *WorkflowResult) pageImpact(r *reader, q WorkflowRequest) error {
	if q.Task != "impact" {
		return nil
	}
	p := *r
	p.operation += ".access"
	p.q.Cursor = q.AccessCursor
	start, err := p.position()
	if err != nil {
		return err
	}
	w.AccessTotal = len(r.access)
	seq := int64(0)
	for i, a := range r.access {
		fragments := max(1, (len(a.VLANs)+7)/8, (len(a.IPs)+3)/4, (len(a.MACs)+3)/4)
		if seq+int64(fragments) <= start {
			seq += int64(fragments)
			continue
		}
		for j := max(0, int(start-seq)); j < fragments; j++ {
			if len(w.Access) >= min(8, q.Limit) {
				w.AccessCursor = p.cursor(seq + int64(j))
				return nil
			}
			if len(w.Access) == 0 {
				w.AccessFirst = i + 1
			}
			w.AccessLast = i + 1
			w.Access = append(w.Access, AccessImpact{Attachment: a.Attachment, Port: a.Port, Offset: j, More: j+1 < fragments, VLANs: windowSlice(a.VLANs, j, 8), IPs: windowSlice(a.IPs, j, 4), MACs: windowSlice(a.MACs, j, 4)})
		}
		seq += int64(fragments)
	}
	if start != 0 && len(w.Access) == 0 {
		return op.ErrArguments
	}
	return nil
}
