package app

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/gatework/fabric/internal/assure"
	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
)

// Unbounded reference deliberately has no production paging shortcuts.
func TestInspectionPageAllRanks(t *testing.T) {
	t.Parallel()
	items := []assure.Inspection{{Status: "observed"}, {Status: "unknown"}, {Status: "pass"}, {Status: "observed", Reason: "divergent"}, {Status: "fail"}}
	for _, filter := range []string{"all", "issues", "failures"} {
		var ref []string
		for _, rank := range []int{0, 1, 2, 3, 4} {
			if filter == "failures" && rank != 0 || filter == "issues" && rank > 2 {
				continue
			}
			for i := range 61 {
				v := items[i%len(items)]
				if assure.InspectionRank(v.Status, v.Reason) == rank {
					ref = append(ref, fmt.Sprint(i))
				}
			}
		}
		for start := 0; start <= len(ref)+1; start++ {
			r := reader{action: "peers.inspect", q: InsightRequest{FailuresOnly: filter == "failures", Issues: filter == "issues"}, page: emptyPage("batch")}
			r.page.Review = &ReviewSummary{}
			page := inspectionPage{start: int64(start), limit: 3}
			for i := range 61 {
				v := items[i%len(items)]
				v.Item = fmt.Sprint(i)
				page.add(&r, &taskRegion{}, &v)
			}
			err := page.finish(&r)
			if start > len(ref) {
				if !errors.Is(err, op.ErrArguments) {
					t.Fatal(filter, start, err)
				}
				continue
			}
			end := min(start+page.limit, len(ref))
			if err != nil || !slices.EqualFunc(r.page.Rows, ref[start:end], func(row TaskRow, id string) bool { return row.Item == id }) ||
				(r.page.NextCursor != "") != (end < len(ref)) || r.page.Review.Total != 61 || r.page.Review.Verdict != "fail" || r.page.Differences != 12 {
				t.Fatalf("filter=%s start=%d got=%+v err=%v", filter, start, r.page, err)
			}
		}
	}
}

func TestFirstHopLearningScope(t *testing.T) {
	t.Parallel()
	path := taskFixture(t)
	ctx := testCaller(t, "reader", true)
	q := FirstHopRequest{DBPath: path, CollectionID: "batch", Region: "dc1", Target: "10.10.100.22", VNI: 10100}
	p, err := InspectFirstHop(ctx, q)
	if err != nil || len(p.Learning) != 1 || p.Learning[0].Local < 1 || p.Learning[0].First.IsZero() {
		t.Fatalf("missing learning %+v %v", p, err)
	}
	denied := (op.Operation{}).WithDeviceAuthorization(ctx, func(string, nd.Device) bool { return false })
	d, err := InspectFirstHop(denied, q)
	if err != nil || len(d.Learning) != 0 {
		t.Fatal("unapproved membership", d, err)
	}
	for _, change := range []func(*FirstHopRequest){
		func(v *FirstHopRequest) { v.VRF = "other" }, func(v *FirstHopRequest) { v.VNI++ }, func(v *FirstHopRequest) { v.CollectionID = "missing" }, func(v *FirstHopRequest) { v.Region = "other" },
	} {
		v := q
		change(&v)
		if p, err := InspectFirstHop(ctx, v); err != nil || len(p.Learning) != 0 {
			t.Fatalf("scope mismatch %+v %v", p, err)
		}
	}
}
