package app

import (
	"cmp"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

//go:embed index.sql
var indexDDL string

const projectionVersion = 6
const rules = "fabric.operational.v7"

type proof struct {
	id, quality, identity, reason string
	at                            time.Time
}

type indexWriter struct {
	evaluationOnly                      bool
	id, key, region, evaluation, policy string
	refs                                map[evidence.Dimension]proof
	objects                             map[string]bool
	outcomes                            map[[2]string]assess.Observation
	statements                          map[string]*sql.Stmt
	tx                                  *sql.Tx
	err                                 error
}

// IndexMember binds the same parsed switch and aligned command proofs used by
// the overlay. The private model never retains command text or rendered config.
func IndexMember(m *environment.Member, sw *device.Switch, commands []cache.CommandReceipt) {
	// The stream stages command bodies on disk before taking the writer lock.
	// Keep only the metadata commandProof needs while the other devices load.
	input := environment.Member{Device: m.Device, Receipt: m.Receipt}
	input.Capture.Outputs = slices.Clone(m.Capture.Outputs)
	for i := range input.Capture.Outputs {
		input.Capture.Outputs[i].Raw = ""
	}
	m.Index = func(ctx context.Context, tx *sql.Tx, id string) error {
		return indexSwitch(ctx, tx, id, &input, sw, commands, rules, false)
	}
}

func indexSwitch(ctx context.Context, tx *sql.Tx, id string, m *environment.Member, sw *device.Switch, commands []cache.CommandReceipt, policy string, evaluationOnly bool) error {
	return projectSwitch(ctx, tx, id, m, sw, commands, policy, evaluationOnly, false)
}

// A repair recomputes the derived rows, then checks them against the frozen
// private evaluation. It must never replace those historical outcomes.
func projectSwitch(ctx context.Context, tx *sql.Tx, id string, m *environment.Member, sw *device.Switch, commands []cache.CommandReceipt, policy string, evaluationOnly, repair bool) (err error) {
	key := m.Receipt.DeviceKey()
	w := indexWriter{evaluationOnly: evaluationOnly, tx: tx, id: id, key: key, region: m.Device.Site, policy: policyDigest(policy), evaluation: evaluationID(id, policy), refs: map[evidence.Dimension]proof{}, objects: map[string]bool{}, outcomes: map[[2]string]assess.Observation{}, statements: map[string]*sql.Stmt{}}
	defer recordIndex(ctx, &w)()
	defer func() {
		for _, s := range w.statements {
			err = errors.Join(err, s.Close())
		}
	}()
	if !evaluationOnly {
		if err := w.install(ctx); err != nil {
			return err
		}
	}
	if len(commands) != len(m.Capture.Outputs) {
		return environment.ErrUnattestedCommand
	}
	w.proofs(ctx, m, sw, commands)
	w.project(ctx, sw)
	w.evidenceRules(ctx)
	if w.err != nil {
		return w.err
	}
	if repair {
		return w.verifyOutcomes(ctx)
	}
	rows := make([]assess.Observation, 0, len(w.outcomes))
	for _, o := range w.outcomes {
		rows = append(rows, o)
	}
	return environment.IndexEvaluation(ctx, tx, id, w.evaluation, rows)
}

func (w *indexWriter) install(ctx context.Context) error {
	tx, id := w.tx, w.id
	var installed bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='fabric_batches')").Scan(&installed); err != nil {
		return err
	}
	if !installed {
		if _, err := tx.ExecContext(ctx, indexDDL); err != nil {
			return fmt.Errorf("fabric: install index: %w", err)
		}
	}
	result, err := tx.ExecContext(ctx, "INSERT INTO fabric_batches(collection_id,version,evaluation_id) VALUES(?,?,?) ON CONFLICT(collection_id) DO NOTHING", id, projectionVersion, w.evaluation)
	if err != nil {
		return err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 1 {
		if err := environment.RegisterEvaluation(ctx, tx, id, w.evaluation, w.policy); err != nil {
			return err
		}
		if err := environment.RegisterPrivateIndexes(ctx, tx, "fabric_batches", "fabric_evidence_refs", "fabric_objects", "fabric_facts", "fabric_relations", "fabric_evaluations"); err != nil {
			return err
		}
		return registerIndexChecks(ctx, tx, id, w.evaluation, w.policy)
	}
	return nil
}

// Only operational evidence is frozen by this projection. Rules needing
// intent or a regional baseline must report a gap until those are bound.
var operationalDigest = func() string {
	catalog, _ := json.Marshal(ArchivedRules())
	return string(evidence.DigestString(fmt.Sprintf("%s/%d/%d/%s", rules, projectionVersion, riskMaxAge, catalog)))
}()

func policyDigest(policy string) string {
	switch policy {
	case rules:
		return operationalDigest
	case rulesV4:
		return digestV4
	case rulesV6:
		return digestV6
	case rulesV5:
		return digestV5
	}
	return string(evidence.DigestString(policy))
}

func evaluationID(id, policy string) string {
	if policy == rules || policy == rulesV4 || policy == rulesV5 || policy == rulesV6 {
		policy = policyDigest(policy)
	}
	return string(evidence.DigestString(id + "\x00" + policy))
}

func (w *indexWriter) exec(ctx context.Context, query string, args ...any) {
	if w.err != nil {
		return
	}
	s := w.statements[query]
	if s == nil {
		s, w.err = w.tx.PrepareContext(ctx, query)
		if w.err != nil {
			return
		}
		w.statements[query] = s
	}
	_, w.err = s.ExecContext(ctx, args...)
}

func (w *indexWriter) proofs(ctx context.Context, m *environment.Member, sw *device.Switch, commands []cache.CommandReceipt) {
	gaps := 0
	dims := device.Dimensions()
	var lldp, cdp bool
	for _, o := range m.Capture.Outputs {
		d, _ := nxos.Dimension(o.Command)
		lldp = lldp || d == device.DimLLDP
		cdp = cdp || d == device.DimCDP
	}
	if !cdp && (lldp || nxos.DiscoveryDimension(sw.Config) == device.DimLLDP) {
		dims[slices.Index(dims, device.DimCDP)] = device.DimLLDP
	} else if lldp {
		dims = append(dims, device.DimLLDP)
	}
	for _, d := range dims {
		ref, i := commandProofForRead(m, sw, commands, d, true)
		if i >= 0 {
			ref.id = environment.ObservationID(w.id, w.key, i)
		} else if ref.reason == "dimension_missing" && sw.Configured() && nxos.Absent(sw.Config, d) && w.refs[device.DimConfig].quality == "complete" {
			ref = w.refs[device.DimConfig]
			ref.quality, ref.reason = "not_applicable", "configuration_absent"
		}
		w.refs[d] = ref
		if ref.quality == "partial" || ref.quality == "missing" {
			gaps++
		}
		at := ""
		if !ref.at.IsZero() {
			at = ref.at.Format(time.RFC3339Nano)
		}
		if w.evaluationOnly {
			continue
		}
		w.exec(ctx, `INSERT INTO fabric_evidence_refs VALUES(?,?,?,nullif(?,''),?,?,?,?)`, w.id, w.key, d, ref.id, at, ref.quality, ref.identity, ref.reason)
	}
	if !w.evaluationOnly {
		w.exec(ctx, "UPDATE fabric_batches SET member_count=member_count+1, gap_count=gap_count+? WHERE collection_id=?", gaps, w.id)
	}
}

// Both replay and preview must use the same receipt as the decoded table.
// Multiple responses to one probe are ambiguous even if the last one parsed.
// correctedProjection replaces only decoder-derived partial coverage known to
// prior NX-OS projections. The physical command, source, clock, and identity
// must be precisely the ones that were re-attested and parsed successfully.
func correctedProjection(m *environment.Member, sw *device.Switch, commands []cache.CommandReceipt, d cache.DimensionReceipt, c cache.CommandReceipt) bool {
	if d.Status != evidence.StatusPartial || !sw.Has(d.Dimension) || !d.MatchesCommand(c.Command) ||
		d.Identity != cache.IdentityMatched || c.Identity != cache.IdentityMatched || c.Source == cache.SourceFallback ||
		c.Failure != "" || c.CollectionID == "" || d.Commands[0] != c {
		return false
	}
	switch d.Dimension {
	case device.DimNVEVNIs:
		return slices.ContainsFunc(sw.State.NVEVNIs, func(v device.NVEVNI) bool { return v.Unconfigured })
	case device.DimPortChannels:
		if len(sw.State.PortChannels) != 0 || !nxos.EmptyPortChannelTable(sw.Config) || !sw.Config.MatchesIdentity(m.Device.Name, m.Device.Mgmt) {
			return false
		}
		config, _ := commandProofForRead(m, sw, commands, device.DimConfig, true)
		return config.quality == "complete"
	default:
		return false
	}
}

func commandProof(m *environment.Member, sw *device.Switch, commands []cache.CommandReceipt, d evidence.Dimension) (proof, int) {
	return commandProofForRead(m, sw, commands, d, false)
}

// Cross-device change and maintenance checks require the whole attempted
// collection. Diagnostic reads may isolate a failed sibling probe.
func commandProofForRead(m *environment.Member, sw *device.Switch, commands []cache.CommandReceipt, d evidence.Dimension, diagnostic bool) (proof, int) {
	ref := proof{quality: "missing", identity: "unknown", reason: "dimension_missing"}
	pos := -1
	for i, o := range m.Capture.Outputs {
		if dim, ok := nxos.Dimension(o.Command); !ok || dim != d {
			continue
		}
		if pos >= 0 {
			ref.reason = "ambiguous_observation"
			return ref, -1
		}
		pos = i
	}
	if pos < 0 || pos >= len(commands) {
		return ref, pos
	}
	c := commands[pos]
	ref.at = c.ObservedAt.UTC()
	if c.Identity == cache.IdentityMatched || c.Identity == cache.IdentityMismatch {
		ref.identity = string(c.Identity)
	}
	status, independent := proofCoverage(m, sw, commands, d, c, diagnostic)
	switch {
	case !status.Usable() || c.Command != m.Capture.Outputs[pos].Command || !c.Source.Available() || c.Failure != "" || !c.Digest.Valid() || ref.at.IsZero():
		ref.reason = "observation_unavailable"
	case c.Identity != cache.IdentityMatched || c.CollectionID == "":
		ref.quality, ref.reason = "partial", "identity_unconfirmed"
	case !status.Complete() || c.Source == cache.SourceFallback || !independent && fleet.DegradedReceipt(&m.Receipt):
		ref.quality, ref.reason = "partial", "observation_incomplete"
	default:
		ref.quality, ref.reason = "complete", ""
	}
	return ref, pos
}

func proofCoverage(m *environment.Member, sw *device.Switch, commands []cache.CommandReceipt, d evidence.Dimension, c cache.CommandReceipt, diagnostic bool) (evidence.Status, bool) {
	status := sw.Coverage.Status(d)
	var independent bool
	for _, r := range m.Receipt.Dimensions {
		if r.Dimension != d && r.Dimension != "commands" && !(d == device.DimConfig && r.Dimension == "config") {
			continue
		}
		if r.Dimension == "commands" && !slices.ContainsFunc(r.Commands, func(other cache.CommandReceipt) bool { return c.Command == other.Command }) {
			continue
		}
		if diagnostic && r.Dimension == "commands" && r.Status == evidence.StatusPartial && fleet.IndependentCommand(&m.Receipt, c) {
			independent = true
			continue
		}
		if diagnostic && r.Dimension == d && correctedProjection(m, sw, commands, r, c) {
			continue
		}
		status = evidence.Worse(status, r.Status)
		if !r.Source.Available() || r.HasFallback() || r.Identity != "" && r.Identity != cache.IdentityMatched {
			status = evidence.Worse(status, evidence.StatusPartial)
		}
	}
	return status, independent
}

type scopeKey struct {
	vrf       string
	vlan, vni int
}

func (w *indexWriter) object(ctx context.Context, d evidence.Dimension, kind, name, perm string, scope scopeKey) string {
	// Internal joins use an unambiguous length-delimited digest. Only a scoped
	// HMAC of this private key crosses the read boundary.
	hash := evidence.NewHasher("fabric.object.v1").String("device", w.key).String("region", w.region).String("vrf", scope.vrf).String("vlan", strconv.Itoa(scope.vlan)).String("vni", strconv.Itoa(scope.vni)).String("kind", kind).String("name", name)
	id := string(hash.Sum())
	if !w.evaluationOnly && !w.objects[id] {
		w.objects[id] = true
		w.exec(ctx, `INSERT INTO fabric_objects VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?)`, w.id, w.key, id, kind, w.region, scope.vrf, scope.vlan, scope.vni, name, perm, d)
	}
	return id
}

func (w *indexWriter) fact(ctx context.Context, d evidence.Dimension, id, attr string, value any, perm string) {
	if w.evaluationOnly {
		return
	}
	b, err := json.Marshal(value)
	if err != nil {
		w.err = err
		return
	}
	w.exec(ctx, `INSERT INTO fabric_facts VALUES(NULL,?,?,?,?,?,?)`, w.id, id, d, attr, string(b), perm)
}
func (w *indexWriter) edge(ctx context.Context, d evidence.Dimension, from, predicate, to string) {
	if w.evaluationOnly {
		return
	}
	w.exec(ctx, `INSERT INTO fabric_relations VALUES(NULL,?,?,?,?,?)`, w.id, from, d, predicate, to)
}

func (w *indexWriter) evaluate(ctx context.Context, d evidence.Dimension, id, rule string, ok bool) {
	status := "pass"
	if !ok {
		status = "fail"
	}
	w.record(ctx, d, id, rule, status)
}

func (w *indexWriter) record(ctx context.Context, d evidence.Dimension, id, rule, status string, proofs ...assess.Proof) {
	severity := ruleCatalog[rule].meta.Severity.String()
	p := w.refs[d]
	key := [2]string{id, rule}
	_, dup := w.outcomes[key]
	extra := extraEvidence(rule, w.policy)
	if p.quality != "complete" || dup || extra != "" && w.refs[extra].quality != "complete" {
		status = "unknown"
	}
	w.outcomes[key] = assess.Observation{DeviceKey: w.key, Subject: id, Rule: rule, Status: status, Severity: severity, Policy: w.policy, ObservedAt: p.at, SupportingAt: w.refs[extra].at, ObservationID: p.id, Evidence: proofs}
	w.exec(ctx, `INSERT INTO fabric_evaluations VALUES(NULL,?,?,?,?,?,?,?) ON CONFLICT(evaluation_id,subject,rule) DO UPDATE SET status='unknown'`, w.id, w.evaluation, id, d, rule, status, severity)
}

func (w *indexWriter) project(ctx context.Context, sw *device.Switch) {
	const cfg = device.DimConfig
	empty := scopeKey{}
	root := w.object(ctx, cfg, "switch", "", "", empty)
	if sw.Configured() && sw.Config.Hostname != "" {
		w.fact(ctx, cfg, root, "hostname", sw.Config.Hostname, "hostname")
	}
	domains := observation.BridgeDomains(sw)
	scope := func(v fabric.VLAN) scopeKey {
		b := domains[v]
		if b.Conflict {
			return scopeKey{vlan: int(v)}
		}
		return scopeKey{vrf: b.VRF, vlan: int(v), vni: int(b.VNI)}
	}
	if sw.Configured() {
		c := sw.Config
		for _, vrf := range slices.Sorted(maps.Keys(c.VRFs)) {
			obj := w.object(ctx, cfg, "vrf", vrf, "", scopeKey{vrf: vrf})
			w.edge(ctx, cfg, obj, "placed_on", root)
			if v := c.VRFs[vrf].VNI; v.Valid() {
				w.edge(ctx, cfg, obj, "mapped_to", w.object(ctx, cfg, "l3_vni", "", "", scopeKey{vrf: vrf, vni: int(v)}))
			}
		}
		running := sw.Memberships()
		w.configuredVLANs(ctx, sw, domains, running)
		w.configuredMembers(ctx, sw, running)
		for _, n := range slices.Sorted(maps.Keys(c.Interfaces)) {
			it := c.Interfaces[n]
			if it.Description != "" {
				w.fact(ctx, cfg, w.port(ctx, cfg, n), "interface_description", it.Description, "interface_description")
			}
		}
		if ip, ok := c.VTEPAddress(); ok {
			w.edge(ctx, cfg, w.object(ctx, cfg, "vtep", ip.String(), "ip", empty), "placed_on", root)
		}
	}
	w.control(ctx, root, sw, scope)
	w.access(ctx, root, sw, scope)
}

func (w *indexWriter) configuredVLANs(ctx context.Context, sw *device.Switch, domains map[fabric.VLAN]device.BridgeDomain, running device.Memberships) {
	const cfg = device.DimConfig
	c := sw.Config
	routed := c.RoutedVLANs()
	for _, v := range slices.Sorted(maps.Keys(c.VLANs)) {
		// An operational binding must never manufacture a configuration edge.
		sc := scopeKey{vlan: int(v), vni: int(c.VLANs[v].VNI)}
		if svi, ok := c.Interfaces[v.SVI()]; ok {
			sc.vrf = cmp.Or(svi.VRF, "default")
		}
		obj := w.object(ctx, cfg, "vlan", "", "", sc)
		w.fact(ctx, cfg, obj, "available", !c.VLANs[v].Unavailable(), "")
		if sc.vni > 0 && routed[v] == "" {
			w.edge(ctx, cfg, obj, "mapped_to", w.object(ctx, cfg, "l2_vni", "", "", sc))
		}
		vlan := v
		if routed[v] != "" {
			vlan = 0
		}
		_, match := running.Lookup(c.VLANs[v].VNI, vlan, routed[v])
		competing := domains[v].Conflict || domains[v].VNI != 0 && (sc.vni == 0 || routed[v] != "")
		if match == device.BindingMatched || match == device.BindingConflict || competing {
			w.evaluate(ctx, device.DimNVEVNIs, obj, "segment_mapping_conflict", match == device.BindingMatched && !competing)
		}
		if svi, ok := c.Interfaces[v.SVI()]; ok {
			sub := w.object(ctx, cfg, "svi", v.SVI(), "", sc)
			w.edge(ctx, cfg, sub, "mapped_to", obj)
			if sc.vrf != "" {
				w.edge(ctx, cfg, sub, "belongs_to", w.object(ctx, cfg, "vrf", sc.vrf, "", scopeKey{vrf: sc.vrf}))
			}
			for _, a := range svi.Addresses {
				w.edge(ctx, cfg, sub, "advertises", w.object(ctx, cfg, "subnet", a.Masked().String(), "ip", sc))
			}
		}
	}
}

// configuredMembers starts from expected objects so that a missing runtime
// row has a stable subject and can only recover under the very same binding.
func (w *indexWriter) configuredMembers(ctx context.Context, sw *device.Switch, running device.Memberships) {
	for _, seg := range sw.Config.Segments() {
		if seg.Member == nil {
			continue
		}
		vlan, unique := seg.VLAN()
		sc := scopeKey{vni: int(seg.VNI)}
		kind := "l2_vni"
		if seg.Layer == device.LayerL3 {
			kind = "l3_vni"
			sc.vrf = seg.VRF
			vlan = 0
		} else if unique {
			sc.vlan = int(vlan)
			if svi, ok := sw.Config.Interfaces[vlan.SVI()]; ok {
				sc.vrf = cmp.Or(svi.VRF, "default")
			}
		}
		obj := w.object(ctx, device.DimConfig, kind, "", "", sc)
		_, match := running.Lookup(seg.VNI, vlan, sc.vrf)
		if match == device.BindingUnknown {
			w.record(ctx, device.DimNVEVNIs, obj, string(check.RuleVNINotOperational), "unknown")
			continue
		}
		w.evaluate(ctx, device.DimNVEVNIs, obj, string(check.RuleVNINotOperational), match == device.BindingMatched)
	}
}

// Report explicitly received dimensions only. An unrequested table has no
// observation and is covered by the reader's per-rule missing-evidence gaps.
func (w *indexWriter) evidenceRules(ctx context.Context) {
	if w.refs[device.DimConfig].quality != "complete" {
		return
	}
	for _, d := range append(device.Dimensions(), device.DimLLDP) {
		p := w.refs[d]
		if p.id == "" || p.quality == "not_applicable" {
			continue
		}
		obj := w.object(ctx, d, "dimension", string(d), "", scopeKey{})
		w.evaluate(ctx, d, obj, string(check.RuleEvidence), p.quality == "complete")
	}
}
