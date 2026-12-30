package reach

import (
	"fmt"

	"github.com/gatework/fabric/internal/topology"
)

// branches retains the existing single-trace wire format. A branch headline
// scopes the following hops. All details belong to the pinned observation,
// not to an asserted flow hash or a synthetic end-to-end probe.
func (f Fabric) branches(left, right []End) Trace {
	t := Trace{From: left[0], To: right[0], Mode: mode(left[0], right[0])}
	var ok, failed, unknown int
	var first *Hop
	for _, a := range left {
		for _, b := range right {
			path := f.branch(a, b)
			if len(t.Hops) == 0 {
				t.L3VNI = path.L3VNI
			}
			if path.Mode != t.Mode || path.L3VNI != t.L3VNI {
				t.L3VNI = 0
				t.Mode = ModeUnknown
			}
			switch path.Verdict {
			case topology.VerdictOK:
				ok++
			case topology.VerdictUnknown:
				unknown++
			case topology.VerdictFail:
				failed++
				if first == nil {
					first = path.Break
				}
			}
			header := Hop{Direction: "全程", Step: "分支 " + a.Switch + " → " + b.Switch, Verdict: path.Verdict, Evidence: path.Mode.String()}
			if path.Break != nil {
				header.Evidence += "，首个异常 " + path.Break.Step
			}
			t.Hops = append(t.Hops, header)
			t.Hops = append(t.Hops, path.Hops...)
		}
	}
	// A single bad leg proves degraded redundancy only when another
	// branch passed. It cannot establish a total failure.
	label := "分支待核"
	t.Verdict = topology.VerdictUnknown
	switch {
	case ok > 0 && failed > 0:
		label = "冗余降级"
	case unknown > 0: // Unobserved alternatives forbid a global conclusion.
	case failed > 0:
		label, t.Verdict, t.Break = "全部分支异常", topology.VerdictFail, first
	default:
		label, t.Verdict = "冗余正常", topology.VerdictOK
	}
	t.Hops = append(t.Hops, Hop{Direction: "全程", Step: label, Verdict: t.Verdict, Evidence: fmt.Sprintf("模型内通过 %d，异常 %d，待核 %d", ok, failed, unknown)})
	t.BranchSummary = &t.Hops[len(t.Hops)-1]
	t.ModeCode, t.VerdictCode = t.Mode.Code(), t.Verdict.Code()
	return t
}
