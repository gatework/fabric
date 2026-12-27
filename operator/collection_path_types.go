package operator

import (
	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/reach"
	"github.com/gatework/netops/v2/evidence"
)

// PathCandidates retains both local and remote sightings for a queried endpoint.
type PathCandidates struct {
	Status    string         `json:"status"`
	Query     string         `json:"query"`
	MACs      []fabric.MAC   `json:"macs"`
	Attached  []PathLocation `json:"attached"`
	Remote    []PathLocation `json:"remote"`
	Anomalies []string       `json:"anomalies,omitempty"`
	Missing   []string       `json:"missing,omitempty"`
}

// PathLocation identifies the reporting switch, the original table and any port evidence.
type PathLocation struct {
	VRF         string             `json:"vrf,omitempty"`
	Conflict    bool               `json:"conflict,omitempty"`
	Bundle      string             `json:"bundle,omitempty"`
	Members     []string           `json:"members,omitempty"`
	Source      evidence.Dimension `json:"source"`
	PortSource  evidence.Dimension `json:"port_source,omitempty"`
	Region      string             `json:"region"`
	Switch      string             `json:"switch"`
	VLAN        fabric.VLAN        `json:"vlan,omitempty"`
	VNI         fabric.VNI         `json:"vni,omitempty"`
	MAC         fabric.MAC         `json:"mac"`
	IP          string             `json:"ip,omitempty"`
	Local       bool               `json:"local"`
	Port        string             `json:"port,omitempty"`
	PeerLearned bool               `json:"peer_learned,omitempty"`
	VTEP        string             `json:"vtep,omitempty"`
	Owners      []string           `json:"owners,omitempty"`
	Producer    string             `json:"producer,omitempty"`
	Sequence    int                `json:"sequence"`
	Flags       string             `json:"flags,omitempty"`
}

// PathEnd is an endpoint resolved to one attachment.
type PathEnd struct {
	Region string      `json:"region"`
	Query  string      `json:"query"`
	Switch string      `json:"switch"`
	Port   string      `json:"port,omitempty"`
	VLAN   fabric.VLAN `json:"vlan"`
	VNI    fabric.VNI  `json:"vni"`
	MAC    fabric.MAC  `json:"mac"`
	IP     string      `json:"ip,omitempty"`
	VRF    string      `json:"vrf,omitempty"`
}

// PathVerdict is the forwarding assessment of a hop or an entire path.
type PathVerdict string

// Verdicts retain the labels used by the path report.
const (
	PathVerdictUnknown PathVerdict = "未知"
	PathVerdictOK      PathVerdict = "正常"
	PathVerdictFail    PathVerdict = "异常"
)

// PathHop reports a forwarding check and its supporting observations.
type PathHop struct {
	Direction string      `json:"direction"`
	Step      string      `json:"step"`
	Verdict   PathVerdict `json:"verdict"`
	Evidence  string      `json:"evidence,omitempty"`
	Hint      string      `json:"hint,omitempty"`
}

// PathTrace describes both directions and identifies the first confirmed break.
type PathTrace struct {
	From    PathEnd     `json:"from"`
	To      PathEnd     `json:"to"`
	Mode    string      `json:"mode"`
	L3VNI   fabric.VNI  `json:"l3vni,omitempty"`
	Spines  []string    `json:"spines,omitempty"`
	Hops    []PathHop   `json:"hops"`
	Verdict PathVerdict `json:"verdict"`
	Break   *PathHop    `json:"break,omitempty"`
}

func pathCandidates(r endpoint.Result) PathCandidates {
	p := PathCandidates{Status: r.Status, Query: r.Query, MACs: r.MACs, Missing: r.Missing, Anomalies: r.Anomalies}
	for _, l := range r.Attached {
		p.Attached = append(p.Attached, PathLocation(l))
	}
	for _, l := range r.Remote {
		p.Remote = append(p.Remote, PathLocation(l))
	}
	return p
}

func pathTrace(t reach.Trace) PathTrace {
	p := PathTrace{
		From: PathEnd(t.From), To: PathEnd(t.To), Mode: t.Mode.String(),
		L3VNI: t.L3VNI, Spines: t.Spines, Verdict: PathVerdict(t.Verdict.String()),
	}
	for i, h := range t.Hops {
		p.Hops = append(p.Hops, PathHop{Direction: h.Direction, Step: h.Step, Verdict: PathVerdict(h.Verdict.String()), Evidence: h.Evidence, Hint: h.Hint})
		if t.Break == &t.Hops[i] {
			p.Break = &p.Hops[i]
		}
	}
	return p
}
