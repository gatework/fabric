package app

import (
	"github.com/gatework/fabric/internal/assure"
	op "github.com/gatework/netops/v2/operator"
)

// Keep rank order stable across regions. Only the first start+limit
// references of a rank can be visible, even if every other rank is empty.
type inspectionPage struct {
	start   int64
	limit   int
	matched int64
	ranks   [5][]inspectionRef
}

type inspectionRef struct {
	region *taskRegion
	row    *assure.Inspection
}

func (p *inspectionPage) add(r *reader, g *taskRegion, v *assure.Inspection) {
	s := r.page.Review
	if s.Total == 0 {
		s.Verdict = "observed"
	}
	s.Total++
	r.tallyTask(v.Status, v.Reason)
	rank := assure.InspectionRank(v.Status, v.Reason)
	if r.q.FailuresOnly && v.Status != "fail" || r.q.Issues && rank > 2 {
		return
	}
	p.matched++
	bucket := p.ranks[rank]
	if int64(len(bucket))-p.start < int64(p.limit) {
		p.ranks[rank] = append(bucket, inspectionRef{g, v})
	}
}

func (p *inspectionPage) finish(r *reader) error {
	if p.start > p.matched {
		return op.ErrArguments
	}
	s := r.page.Review
	if s.Total == 0 {
		s.Verdict = "not_observed"
	}
	if r.page.GapCount > 0 && s.Verdict != "fail" {
		s.Verdict = "unknown"
	}
	skip := int(p.start)
	for _, bucket := range p.ranks {
		if skip >= len(bucket) {
			skip -= len(bucket)
			continue
		}
		n := min(len(bucket)-skip, p.limit-len(r.page.Rows))
		for _, v := range bucket[skip : skip+n] {
			r.page.Rows = append(r.page.Rows, r.inspectionRow(v.region, *v.row))
		}
		skip = 0
		if len(r.page.Rows) == p.limit {
			break
		}
	}
	r.attachTaskProofs()
	if end := p.start + int64(len(r.page.Rows)); end < p.matched {
		r.page.NextCursor = r.cursor(end)
	}
	return nil
}
