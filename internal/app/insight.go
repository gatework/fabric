package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/fleet"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

// InsightRequest selects one immutable acquisition or a pair of evaluations.
// Subject and evidence IDs are issued by a prior response to the same caller.
type InsightRequest struct {
	boundaries   environment.Boundaries
	runtimeTTL   time.Duration // Environment policy, never accepted from the wire.
	Layer        string        `json:"layer,omitempty"`
	Protocol     string        `json:"protocol,omitempty"`
	Issues       bool          `json:"issues,omitempty"`
	FailuresOnly bool          `json:"failures_only,omitempty"`
	Previous     string        `json:"previous_collection_id,omitempty"`
	Environment  string        `json:"environment,omitempty"`
	Collection   string        `json:"collection_id,omitempty"`
	Subject      string        `json:"subject_id,omitempty"`
	Evidence     string        `json:"evidence_id,omitempty"`
	Evaluation   string        `json:"evaluation_id,omitempty"`
	Before       string        `json:"before,omitempty"`
	After        string        `json:"after,omitempty"`
	Kind         string        `json:"kind,omitempty"`
	Name         string        `json:"name,omitempty"`
	IP           string        `json:"ip,omitempty"`
	MAC          string        `json:"mac,omitempty"`
	Fields       []string      `json:"fields,omitempty"`
	Scenario     string        `json:"scenario,omitempty"`
	Attribute    string        `json:"attribute,omitempty"`
	Predicate    string        `json:"predicate,omitempty"`
	Rule         string        `json:"rule_id,omitempty"`
	Severity     string        `json:"severity,omitempty"`
	Region       string        `json:"region,omitempty"`
	VRF          string        `json:"vrf,omitempty"`
	VLAN         int           `json:"vlan,omitempty"`
	VNI          int           `json:"vni,omitempty"`
	Cursor       string        `json:"cursor,omitempty"`
	Limit        int           `json:"limit,omitempty"`
	Source       string        `json:"source_id,omitempty"`
	Target       string        `json:"target_id,omitempty"`
	Change       string        `json:"change,omitempty"`
}

// Scope identifies the observing device and its proven forwarding domain.
type Scope struct {
	Device string `json:"device_id"`
	Region string `json:"region,omitempty"`
	VRF    string `json:"vrf,omitempty"`
	VLAN   int    `json:"vlan,omitempty"`
	VNI    int    `json:"vni,omitempty"`
}

// ObjectRef identifies an object within this principal and policy generation.
type ObjectRef struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Scope Scope  `json:"scope"`
	Name  string `json:"name,omitempty"`
}

// Fact retains positive, negative and zero observations as typed JSON scalars.
type Fact struct {
	ID          string    `json:"id"`
	Subject     ObjectRef `json:"subject"`
	Attribute   string    `json:"attribute"`
	Value       any       `json:"value"`
	Source      string    `json:"source"`
	EvidenceIDs []string  `json:"evidence_ids"`
}

// Relation is a directed edge backed by a specific acquisition.
type Relation struct {
	Source      string    `json:"source"`
	ID          string    `json:"id"`
	From        ObjectRef `json:"from"`
	Predicate   string    `json:"predicate"`
	To          ObjectRef `json:"to"`
	EvidenceIDs []string  `json:"evidence_ids"`
}

// EvidenceRef is safe to share without disclosing the private command or its body.
type EvidenceRef struct {
	ID         string `json:"id"`
	Collection string `json:"collection_id"`
	Device     string `json:"device_key"`
	Dimension  string `json:"dimension"`
	ObservedAt string `json:"observed_at,omitempty"`
	Quality    string `json:"quality"`
	Identity   string `json:"identity"`
	Freshness  string `json:"freshness"`
}

// Finding separates rule verdicts from changes relative to earlier evidence.
type Finding struct {
	DisplayDevice string    `json:"-"` // Authorized workflow label for terminal output only.
	Historical    string    `json:"historical_transition,omitempty"`
	Rule          string    `json:"rule_id"`
	Subject       ObjectRef `json:"subject"`
	Severity      string    `json:"severity"`
	Verdict       string    `json:"verdict"`
	EvidenceIDs   []string  `json:"evidence_ids"`
	Transition    string    `json:"transition,omitempty"`
	Reason        string    `json:"reason,omitempty"`
}

// Gap describes evidence that is missing or inadequate for a conclusion.
type Gap struct {
	Code      string `json:"code"`
	Subject   string `json:"subject,omitempty"`
	Dimension string `json:"dimension,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// NextAction suggests a follow-up without authorizing or running it.
type NextAction struct {
	Operation   string         `json:"operation"`
	Arguments   map[string]any `json:"arguments"`
	Reason      string         `json:"reason"`
	Permissions []string       `json:"required_permissions"`
}

// Preview summarizes an offline increment without exposing a device script.
type Preview struct {
	Change      string `json:"change"`
	Disposition string `json:"disposition"`
	Reason      string `json:"reason,omitempty"`
	VLAN        int    `json:"vlan,omitempty"`
}

// EvidencePage is the original wire contract for existing atomic actions.
// Coverage and gap count describe the complete selection.
type EvidencePage struct {
	Quality     *CollectionQuality `json:"quality,omitempty"`
	References  []ReferenceInfo    `json:"references,omitempty"`
	Review      *ReviewSummary     `json:"review,omitempty"`
	Explanation *RuleDescriptor    `json:"explanation,omitempty"`

	Policy       string        `json:"policy_digest,omitempty"`
	BeforePolicy string        `json:"before_policy_digest,omitempty"`
	Diagnosis    *Diagnosis    `json:"diagnosis,omitempty"`
	Collection   string        `json:"collection_id,omitempty"`
	Evaluation   string        `json:"evaluation_id,omitempty"`
	Coverage     string        `json:"coverage"`
	GapCount     int           `json:"gap_count"`
	Objects      []ObjectRef   `json:"objects"`
	Facts        []Fact        `json:"facts"`
	Relations    []Relation    `json:"relations"`
	Findings     []Finding     `json:"findings"`
	Evidence     []EvidenceRef `json:"evidence"`
	Gaps         []Gap         `json:"gaps"`
	Actions      []NextAction  `json:"actions"`
	NextCursor   string        `json:"next_cursor,omitempty"`
	Preview      *Preview      `json:"preview,omitempty"`
}

// TaskPage extends the original wire schema for table-oriented operations.
type TaskPage struct {
	EvidencePage
	Rows        []TaskRow `json:"rows,omitempty"`
	Differences int       `json:"differences,omitempty"`
}

// Insight keeps the operation-specific extensions optional in the encoded reply.
type Insight struct {
	TaskPage
	Receipts []RouteReceipt `json:"receipts,omitempty"`
}

// Document is shared by direct CLI and native operation callers. Keep the
// envelope references consistent with the authorized, bounded result page.
func (p Insight) Document(id, request string) map[string]any {
	refs := make([]string, 0, len(p.Evidence))
	for _, ref := range p.Evidence {
		refs = append(refs, ref.ID)
	}
	return term.OperationDocument(id, request, map[string]any{
		"schema": id + ".v" + strconv.Itoa(InsightVersion(id)), "generated": time.Now().UTC(), "status": p.Status(),
		"result": p, "evidence": refs, "issues": p.Gaps, "next_actions": p.Actions,
	})
}

// Status keeps confirmed failures visible even if other evidence is missing.
func (p Insight) Status() string {
	unknown := false
	if p.Review != nil {
		if p.Differences > 0 {
			return "findings"
		}
		switch p.Review.Verdict {
		case "fail", "blocked", "risky":
			return "findings"
		case "unknown":
			unknown = true
		}
	}
	for _, f := range p.Findings {
		unknown = unknown || f.Verdict == "unknown"
		if f.Verdict == "fail" && f.Transition != "incomparable" {
			return "findings"
		}
	}
	if unknown || p.Coverage != "complete" {
		return "partial"
	}
	if p.Preview != nil && p.Preview.Disposition == "blocked" {
		return "needs_review"
	}
	return "ok"
}

func emptyPage(id string) Insight {
	base := EvidencePage{Collection: id, Coverage: "complete", Objects: []ObjectRef{}, Facts: []Fact{}, Relations: []Relation{}, Findings: []Finding{}, Evidence: []EvidenceRef{}, Gaps: []Gap{}, Actions: []NextAction{}}
	return Insight{EvidencePage: base}
}

type reader struct {
	learning              bool // collect only optional, verified endpoint clues for a first-hop request
	access                []AccessImpact
	refreshGaps           map[string][]string
	priorInventory        *inventoryData    // Validated first side of a risk comparison.
	reviewKeys            map[string]string // local object identities independent of display tokens
	taskProofs            map[string][]taskProof
	runtimeWindow         fleet.RuntimeWindow
	digest                string
	memberCount, gapCount int

	sameBatch     bool
	batchNotNewer bool
	unrestricted  bool
	limit         int
	policy        string
	q             InsightRequest
	path, action  string
	caller        op.Caller
	signer        hash.Hash // One caller, used sequentially within this read only.
	page          Insight
	members       []indexedMember
	keys          []string
	devices       map[string]string
	subject       string
	operation     string
	missing       []string
	now           time.Time
}

// LocalCaller uses a separately provisioned deployment key for stable CLI
// links. No database contents or guessable identifiers serve as secrets.
func LocalCaller(env, file string, fields map[string]bool) (op.Caller, error) {
	key, err := op.LoadIdentityKey(file)
	if err != nil {
		return op.Caller{}, err
	}
	return op.ScopeCaller(op.Caller{Actor: fmt.Sprintf("uid-%d", os.Geteuid()), Environment: env, PolicyDigest: "fabric.cli.v1", Fields: fields}, key)
}

func validSelection(action string, q InsightRequest) bool {
	if (q.Issues || q.FailuresOnly) && (q.Issues && q.FailuresOnly || action != "peers.inspect" && action != "gateway.inspect") {
		return false
	}
	if (q.Layer != "" || q.Protocol != "") && (action != "peers.inspect" || !assure.ValidPeerFilter(q.Layer, q.Protocol)) {
		return false
	}
	switch q.Severity {
	case "", "low", "medium", "high", "critical":
	default:
		return false
	}
	switch action {
	case "endpoint.lookup":
		return q.Collection != "" && (q.IP != "") != (q.MAC != "") && q.Name == ""
	case "route.receipts":
		return q.Collection == "" && q.IP != "" && q.MAC == "" && q.Name == "" && q.VRF != ""
	case "route.lookup":
		return q.Collection != "" && q.IP != "" && q.MAC == "" && q.Name == "" && q.VRF != ""
	case "baseline.evaluate", "baseline.explain", "intent.drift", "maintenance.assess":
		return q.Collection != "" && q.Subject != "" && !strings.Contains(q.Subject, ".")
	case "region.evaluate":
		return q.Collection != "" && q.Region != "" && (q.Rule == "" || ruleCatalog[q.Rule].kind == "region") && (q.Previous == "" || q.Rule == "" || q.Rule == "fabric.regression")
	case "path.trace":
		return q.Collection != "" && q.Source != "" && q.Target != "" && q.Source != q.Target
	case "risk.explain":
		return q.Collection != "" && q.Subject != "" && q.Rule != ""
	case "retry.review":
		return q.Collection != "" && q.Previous != "" && q.Collection != q.Previous
	case "risk.recheck":
		return q.Subject != "" && q.Rule != "" && q.Before != "" && q.After != "" && q.Before != q.After
	case "risk.compare":
		return q.Before != "" && q.After != "" && q.Before != q.After
	case "change.preview":
		return q.Collection != "" && q.VNI > 0 && q.Source != "" && q.Target != "" && q.Source != q.Target && (q.Change == "vlan_vni_add" || q.Change == "svi_gateway_add")
	case "evidence.explain":
		return q.Collection != "" && q.Evidence != ""
	default:
		return q.Collection != ""
	}
}

// ReadInsight never opens a writer, dials a device, or resolves current intent.
func ReadInsight(ctx context.Context, path, action string, q InsightRequest) (Insight, error) {
	if q.Limit == 0 {
		q.Limit = 20
	}
	if q.Limit < 1 || q.Limit > 100 || q.VNI < 0 || q.VNI > 16777214 || q.VLAN < 0 || q.VLAN > 4094 || q.Environment == "" || !validSelection(action, q) {
		return Insight{}, op.ErrArguments
	}
	caller, ok := op.CallerFrom(ctx)
	if !ok {
		var err error
		file := os.Getenv("GATEWORK_IDENTITY_KEY_FILE")
		if file == "" {
			file = path + ".identity-key"
		}
		caller, err = LocalCaller(q.Environment, file, map[string]bool{})
		if err != nil {
			return Insight{}, err
		}
	}
	if len(caller.Key) != 32 || caller.Environment != q.Environment || caller.Managed && op.DeviceAuthorization(ctx) == nil {
		return Insight{}, op.ErrDenied
	}
	if err := normalizeSelection(action, &q, caller); err != nil {
		return Insight{}, err
	}
	r := reader{path: path, operation: action, action: action, caller: caller, q: q, limit: q.Limit, now: time.Now().UTC()}
	switch action {
	case "risk.explain":
		r.action = "risk.evaluate"
	case "risk.recheck":
		r.action = "risk.compare"
	}
	ctx = environment.WithPrivateEnvironment(ctx, q.Environment)
	err := r.read(ctx)
	if ctx.Err() != nil {
		return Insight{}, ctx.Err()
	}
	if err != nil {
		code := "collection_unavailable"
		switch {
		case errors.Is(err, environment.ErrGenerationChanged):
			code = "collection_changed"
		case errors.Is(err, errNotIndexed):
			code = "projection_unavailable"
		case errors.Is(err, environment.ErrReplayUnavailable), errors.Is(err, fs.ErrNotExist):
		default:
			return Insight{}, err
		}
		p := emptyPage(q.Collection)
		p.Gaps = append(p.Gaps, Gap{Code: code})
		p.GapCount = 1
		p.Coverage = "missing"
		return p, nil
	}
	return r.page, nil
}

// Keep headroom for the envelope, evidence references and next actions.
// On unusually long records, retry with a shorter page without changing the
// original request bound into its cursor. Never return truncated JSON.
func (r *reader) fitPage(ctx context.Context, read func() error) error {
	initial, digest := r.page, r.digest
	for attempt := 1; ; attempt++ {
		start := time.Now()
		r.page, r.digest = initial, digest
		r.missing = nil
		if err := read(); err != nil {
			return err
		}
		if r.operation == "risk.explain" || r.operation == "risk.recheck" {
			for _, rule := range policyRules(r.page.Policy) {
				if rule.ID == r.q.Rule {
					r.page.Explanation = &rule
					break
				}
			}
			if r.operation == "risk.recheck" && len(r.page.Findings) == 0 {
				r.gap(Gap{Code: "no_comparable_finding", Subject: r.q.Subject})
			}
		}
		readTime := time.Since(start)
		encode := time.Now()
		size, err := r.fitTaskRows()
		if err != nil {
			return err
		}
		riskLogger(ctx).DebugContext(ctx, "fabric insight page",
			"operation", r.action, "read", readTime, "encode", time.Since(encode),
			"attempt", attempt, "limit", r.limit, "bytes", size,
			"gaps", r.page.GapCount, "has_more", r.page.NextCursor != "")
		if size <= 48<<10 {
			return nil
		}
		if r.limit == 1 {
			return term.ErrResultLimit
		}
		r.limit = max(1, r.limit/2)
	}
}

type byteCounter int

func (n *byteCounter) Write(p []byte) (int, error) {
	*n += byteCounter(len(p))
	return len(p), nil
}

// Let the encoder reuse its buffer without copying a full page just to
// measure it. Encode adds exactly one newline beyond Marshal's payload.
func encodedPageSize(page *Insight) (int, error) {
	var n byteCounter
	if err := json.NewEncoder(&n).Encode(page); err != nil {
		return 0, err
	}
	return int(n) - 1, nil
}

func (r *reader) token(label, value string) string {
	if r.signer == nil {
		r.signer = hmac.New(sha256.New, r.caller.Key)
	} else {
		r.signer.Reset()
	}
	r.signer.Write([]byte("fabric.v1\x00" + label + "\x00" + value))
	return base64.RawURLEncoding.EncodeToString(r.signer.Sum(nil)[:18])
}

func (r *reader) objectID(key, id string) string {
	return r.deviceID(key) + "." + r.token("object", id)
}

func (r *reader) evidenceID(key, id string) string {
	return r.deviceID(key) + "." + r.token("evidence", id)
}

// Task rows already have a whole-batch verdict. Shorten only the emitted
// slice, keeping the cursor relative to the request, without replaying every
// device again for each size adjustment.
func (r *reader) fitTaskRows() (int, error) {
	size, err := encodedPageSize(&r.page)
	if err != nil || size <= 48<<10 || len(r.page.Rows) == 0 {
		return size, err
	}
	start, err := r.position()
	if err != nil {
		return 0, err
	}
	for size > 48<<10 {
		if len(r.page.Rows) < 2 {
			return 0, term.ErrResultLimit
		}
		r.page.Rows = r.page.Rows[:len(r.page.Rows)/2]
		r.attachTaskProofs()
		r.page.NextCursor = r.cursor(start + int64(len(r.page.Rows)))
		size, err = encodedPageSize(&r.page)
		if err != nil {
			return 0, err
		}
	}
	return size, nil
}

// A full view uses the immutable batch digest. A restricted view must also
// commit to the actual authorized key set, including its order.
func (r *reader) cursorScope() string {
	if r.unrestricted {
		return r.digest
	}
	return r.digest + ":" + strings.Join(r.keys, ",")
}

func (r *reader) cursor(seq int64) string {
	q := r.q
	q.Cursor = ""
	b, _ := json.Marshal(q)
	n := strconv.FormatInt(seq, 10)
	return n + "." + r.token("cursor", strconv.Itoa(projectionVersion)+"\x00"+r.page.Evaluation+"\x00"+r.operation+"\x00"+string(b)+"\x00"+r.cursorScope()+"\x00"+n)
}

func (r *reader) position() (int64, error) {
	if r.q.Cursor == "" {
		return 0, nil
	}
	n, _, _ := strings.Cut(r.q.Cursor, ".")
	seq, err := strconv.ParseInt(n, 10, 64)
	if err != nil || seq <= 0 || !hmac.Equal([]byte(r.cursor(seq)), []byte(r.q.Cursor)) {
		return 0, op.ErrArguments
	}
	return seq, nil
}
