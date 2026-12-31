package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

var errNotIndexed = errors.New("fabric: projection unavailable")

// Keep the inventory, device bodies and preview in a single generation.
// A byte-budget retry only replays the page query in the authorized view.
func (r *reader) read(ctx context.Context) error {
	r.page = emptyPage(r.q.Collection)
	if r.action == "route.lookup" || r.action == "route.receipts" {
		return r.fitPage(ctx, func() error { return r.routeTask(ctx) })
	}
	if r.action == "risk.compare" {
		return r.compare(ctx)
	}
	return environment.Read(ctx, r.path, func(db *sql.DB) error {
		if err := r.selectMembers(ctx, db); err != nil {
			if r.action == "evidence.explain" && errors.Is(err, errNotIndexed) {
				return r.explainPoint(ctx, db)
			}
			return err
		}
		return r.fitPage(ctx, func() error { return r.readSelected(ctx, db) })
	})
}

func (r *reader) readSelected(ctx context.Context, db *sql.DB) error {
	switch r.action {
	case "peers.inspect", "gateway.inspect", "endpoint.lookup":
		return r.inspectTask(ctx, db)
	case "reference.list", "baseline.evaluate", "baseline.explain", "intent.drift", "region.evaluate", "path.trace", "maintenance.assess":
		return r.reviewPinned(ctx, db)
	case "collection.quality", "retry.review":
		return r.collectionQuality(ctx, db)
	case "evidence.gaps":
		return r.gapPage(ctx, db)
	}
	if r.action == "evidence.explain" {
		return r.explain(ctx, db)
	}
	if err := r.coverage(ctx, db); err != nil {
		return err
	}
	if r.action == "change.preview" {
		return r.preview(ctx, db)
	}
	if err := r.records(ctx, db); err != nil {
		return err
	}
	if err := r.support(ctx, db, r.q.Collection, r.keys); err != nil {
		return err
	}
	switch r.action {
	case "endpoint.attachments", "evpn.route", "relation.list":
		return r.domainSupport(ctx, db)
	case "diagnose", "risk.evaluate", "risk.list":
		if err := r.ruleCoverage(ctx, db); err != nil {
			return err
		}
		if r.action == "diagnose" {
			r.diagnose()
		}
	case "object.resolve":
		if (r.q.IP != "" || r.q.Name != "" || r.q.MAC != "") && (len(r.page.Objects) > 1 || r.page.NextCursor != "" || r.q.Cursor != "") {
			r.gap(Gap{Code: "ambiguous_object", Reason: "narrow_scope"})
		}
	}
	return nil
}

func (r *reader) selectMembers(ctx context.Context, db *sql.DB) error {
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='fabric_batches')`).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errNotIndexed
	}
	var version int
	err := db.QueryRowContext(ctx, `SELECT evaluation_id,member_count,gap_count,digest,version FROM fabric_batches JOIN collections USING(collection_id) JOIN collection_hash USING(collection_id) WHERE module='fabric' AND collection_id=? AND version IN (4,?)`, r.q.Collection, projectionVersion).Scan(&r.page.Evaluation, &r.memberCount, &r.gapCount, &r.digest, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return errNotIndexed
	}
	if err != nil {
		return err
	}
	if r.q.Evaluation != "" {
		if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM fabric_index_versions WHERE collection_id=? AND evaluation_id=?)", r.q.Collection, r.q.Evaluation).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return environment.ErrReplayUnavailable
		}
		r.page.Evaluation = r.q.Evaluation
	}
	switch r.action {
	case "risk.compare", "risk.list", "risk.evaluate", "diagnose":
		if err := r.selectEvaluation(ctx, db, version); err != nil {
			return err
		}
	}
	if err := r.authorize(ctx, db); err != nil {
		return err
	}
	if r.action == "maintenance.assess" {
		return nil
	}
	return r.selectObjects(ctx, db)
}

func (r *reader) selectEvaluation(ctx context.Context, db *sql.DB, version int) error {
	if version == projectionVersion {
		// Select identity, validation state and cursor generation in one
		// lookup. Older archives have no page generations.
		var dirty bool
		var generation int64
		err := db.QueryRowContext(ctx, `SELECT v.policy,v.dirty,g.generation FROM fabric_index_versions v
 JOIN private_evaluation_headers USING(evaluation_id,collection_id,policy)
 JOIN fabric_risk_pages g USING(evaluation_id,collection_id)
 WHERE v.collection_id=? AND v.evaluation_id=?`, r.q.Collection, r.page.Evaluation).Scan(&r.policy, &dirty, &generation)
		if errors.Is(err, sql.ErrNoRows) {
			return errEvaluationMismatch
		}
		if err != nil {
			return err
		}
		if dirty {
			if err := checkEvaluationRows(ctx, db, r.q.Collection); err != nil {
				return err
			}
		}
		r.digest += fmt.Sprintf(":%d", generation)
	} else {
		if err := verifyEvaluation(ctx, db, r.q.Collection, r.page.Evaluation); err != nil {
			return err
		}
		if err := db.QueryRowContext(ctx, "SELECT policy FROM private_evaluation_headers WHERE evaluation_id=? AND collection_id=?", r.page.Evaluation, r.q.Collection).Scan(&r.policy); err != nil {
			return err
		}
	}
	if policyVersion(r.policy) == "" || version == 4 && r.policy == operationalDigest {
		return environment.ErrReplayUnavailable
	}
	r.page.Policy = r.policy
	return nil
}

func (r *reader) selectObjects(ctx context.Context, db *sql.DB) error {
	if r.action == "change.preview" {
		var keys []string
		for _, id := range []string{r.q.Source, r.q.Target} {
			key, err := r.deviceKey(id)
			if err != nil || r.devices[key] != id {
				return environment.ErrReplayUnavailable
			}
			keys = append(keys, key)
		}
		r.keys = keys
		r.unrestricted = false
	}
	if r.q.Subject != "" {
		k, err := r.deviceKey(r.q.Subject)
		if err != nil {
			return err
		}
		r.keys = []string{k}
		r.unrestricted = false
		if r.q.Subject == r.devices[k] {
			return nil
		}
		rows, err := db.QueryContext(ctx, "SELECT subject FROM fabric_objects WHERE collection_id=? AND device_key=?", r.q.Collection, k)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			if r.objectID(k, id) == r.q.Subject {
				r.subject = id
				return nil
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return environment.ErrReplayUnavailable
	}
	return nil
}

func (r *reader) authorize(ctx context.Context, db *sql.DB) error {
	allow := op.DeviceAuthorization(ctx)
	r.devices = map[string]string{}

	r.keys = nil
	r.members = nil
	// The unrestricted, pseudonymous local view does not need any inventory
	// fields. Never use this path when a device authorization hook is bound.
	if !isFleetTask(r.action) && !r.caller.Managed && allow == nil && r.q.Region == "" && !r.caller.Fields["ip"] {
		r.unrestricted = true
		return r.localKeys(ctx, db)
	}
	members, err := r.inventory(ctx, db)
	if err != nil {
		return err
	}
	r.members = members
	r.keys = make([]string, 0, len(members))
	for _, m := range members {
		if err := ctx.Err(); err != nil {
			return err
		}
		d := m.device
		if r.q.Region != "" && r.q.Region != d.Site || allow != nil && !allow("fabric", d.Clone()) {
			continue
		}
		r.keys = append(r.keys, m.key)
	}
	if len(r.keys) == 0 || len(members) != r.memberCount {
		return environment.ErrReplayUnavailable
	}
	r.unrestricted = len(r.keys) == len(members)
	return nil
}

type indexedMember struct {
	key    string
	device nd.Device
}

// inventoryData contains no authority decisions. An overlapping inventory
// read may supply only members, in which case both sides decode normally.
type inventoryData struct {
	members []indexedMember
	records []string
}

func loadInventory(ctx context.Context, db *sql.DB, collection string, count int) ([]indexedMember, error) {
	var data inventoryData
	if err := data.read(ctx, db, collection, count, nil, false); err != nil {
		return nil, err
	}
	return data.members, nil
}

// Compare ordered rows in one read view. Only reuse a validated member
// when both the device key and the complete stored JSON match. Site,
// labels and other authorization inputs are not all part of the key.
func (data *inventoryData) read(ctx context.Context, db *sql.DB, collection string, count int, prior *inventoryData, remember bool) error {
	rows, err := db.QueryContext(ctx, `SELECT device_key,device_json FROM private_members WHERE collection_id=? ORDER BY device_key`, collection)
	if err != nil {
		return err
	}
	defer rows.Close()
	capacity := min(max(count, 0), 1024)
	if prior == nil {
		prior = &inventoryData{}
	}
	if len(prior.records) == 0 {
		data.members = make([]indexedMember, 0, capacity)
	}
	if remember {
		data.records = make([]string, 0, capacity)
	}
	var key, raw string
	var buf []byte
	n := 0
	for rows.Next() {
		if err := rows.Scan(&key, &raw); err != nil {
			return err
		}
		// Share the immutable prefix until the first changed row.
		if data.members == nil && n < len(prior.records) && prior.members[n].key == key && prior.records[n] == raw {
			n++
			continue
		}
		if data.members == nil {
			data.members = make([]indexedMember, 0, capacity)
			if n != 0 {
				data.members = append(data.members, prior.members[:n]...)
			}
		}
		data.members = append(data.members, indexedMember{key: key})
		m := &data.members[n]
		buf = append(buf[:0], raw...)
		if json.Unmarshal(buf, &m.device) != nil || cache.DeviceKey(m.device, m.device.Labels["view"]) != key {
			return environment.ErrReplayUnavailable
		}
		// Bound additional retained text to 1 MiB, even on corrupt counts.
		if n < cap(data.records) && len(raw) <= 1024 && n == len(data.records) {
			data.records = append(data.records, raw)
		}
		n++
	}
	if data.members == nil {
		data.members = prior.members[:n:n]
	}
	return rows.Err()
}

func (r *reader) localKeys(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "SELECT device_key FROM private_members WHERE collection_id=? ORDER BY device_key", r.q.Collection)
	if err != nil {
		return err
	}
	defer rows.Close()
	var key string
	for rows.Next() {
		if err := rows.Scan(&key); err != nil {
			return err
		}
		r.keys = append(r.keys, key)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(r.keys) == 0 || len(r.keys) != r.memberCount {
		return environment.ErrReplayUnavailable
	}
	return nil
}

func (r *reader) deviceID(key string) string {
	if v := r.devices[key]; v != "" {
		return v
	}
	token := r.token("device", key)
	r.devices[key] = token
	if r.reviewKeys != nil {
		r.reviewKeys[token] = key
	}
	return token
}

func (r *reader) deviceKey(ref string) (string, error) {
	prefix, _, _ := strings.Cut(ref, ".")
	for _, key := range r.keys {
		if r.deviceID(key) == prefix {
			return key, nil
		}
	}
	return "", environment.ErrReplayUnavailable
}

func (r *reader) selection() any {
	if r.unrestricted {
		return nil
	}
	b, _ := json.Marshal(r.keys)
	return string(b)
}

func (r *reader) coverage(ctx context.Context, db *sql.DB) error {
	dimensions := map[string][]string{
		"bgp.peer": {"bgp_evpn"}, "ospf.neighbor": {"ospf"}, "interface.inspect": {"interfaces"}, "portchannel.inspect": {"port_channels"},
		"capacity.inspect": {"configuration", "interfaces", "cdp", "port_channels", "macs", "nve_peers"},
		"nve.peer":         {"nve_peers"}, "vpc.inspect": {"configuration", "vpc", "port_channels"},
		"segment.inspect": {"configuration", "nve_vnis"}, "endpoint.attachments": {"configuration", "macs", "nve_vnis", "vpc"},
		"evpn.route": {"l2routes", "mac_ips", "configuration", "nve_vnis"}, "change.preview": {"configuration"},
	}
	resource, err := r.resourceDimensions(ctx, db)
	if err != nil {
		return err
	}
	if resource != nil {
		dimensions[r.action] = resource
	} else if runtimeOnlyMember(r.q.Rule, r.policy) {
		dimensions[r.action] = []string{"vpc"}
	} else if r.q.Rule != "" {
		dimensions[r.action] = ruleDimensions(r.q.Rule)
	} else if r.q.Scenario != "" {
		dimensions[r.action] = scenarioDimensions(r.q.Scenario)
	}
	query := `SELECT device_key,dimension,quality,reason FROM fabric_evidence_refs WHERE collection_id=? AND quality IN ('partial','missing')`
	args := []any{r.q.Collection}
	if !r.unrestricted {
		query += " AND device_key IN (SELECT value FROM json_each(?))"
		args = append(args, r.selection())
	}
	if dims := dimensions[r.action]; dims != nil {
		b, _ := json.Marshal(dims)
		query += " AND dimension IN (SELECT value FROM json_each(?))"
		args = append(args, string(b))
	}
	count := r.gapCount
	if !r.unrestricted || dimensions[r.action] != nil {
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM ("+query+")", args...).Scan(&count); err != nil {
			return err
		}
	}
	if count > 0 && r.action == "diagnose" {
		if err := r.collectMissing(ctx, db, "SELECT DISTINCT dimension FROM ("+query+") ORDER BY dimension", args); err != nil {
			return err
		}
	}
	if count == 0 {
		return nil
	}
	rows, err := db.QueryContext(ctx, query+" ORDER BY device_key,dimension LIMIT 8", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key, dim, quality, reason string
		if err := rows.Scan(&key, &dim, &quality, &reason); err != nil {
			return err
		}
		r.gap(Gap{Code: reason, Subject: r.deviceID(key), Dimension: dim, Reason: quality})
	}
	r.page.GapCount = count
	if count > len(r.page.Gaps) {
		args := map[string]any{"collection_id": r.q.Collection}
		if r.q.Subject != "" {
			args["subject_id"] = r.q.Subject
		}
		if r.q.Region != "" {
			args["region"] = r.q.Region
		}
		if !r.caller.Managed {
			args["environment"] = r.q.Environment
		}
		r.page.Actions = append(r.page.Actions, NextAction{Operation: "fabric.evidence.gaps", Arguments: args, Reason: "additional_evidence_gaps", Permissions: []string{"read"}})
	}
	return rows.Err()
}

func (r *reader) gap(g Gap) {
	r.needProbe(g.Subject, g.Dimension)
	p := &r.page
	p.Coverage = "partial"
	p.GapCount++
	if len(p.Gaps) == 8 && g.Dimension == "" {
		// A structural blocker must survive a full sample of missing probes.
		for i := len(p.Gaps) - 1; i >= 0; i-- {
			if p.Gaps[i].Dimension != "" {
				p.Gaps[i] = g
				break
			}
		}
	}
	if len(p.Gaps) < 8 {
		p.Gaps = append(p.Gaps, g)
		if g.Dimension != "" && !(r.action == "object.resolve" && r.q.Subject == g.Subject) {
			for i := range p.Actions {
				a := &p.Actions[i]
				if a.Operation == "fabric.collect.preview" && a.Arguments["subject_id"] == g.Subject {
					dims, _ := a.Arguments["dimension"].([]string)
					if !slices.Contains(dims, g.Dimension) {
						a.Arguments["dimension"] = append(dims, g.Dimension)
					}
					return
				}
			}
			args := map[string]any{"collection_id": r.q.Collection, "subject_id": g.Subject, "dimension": []string{g.Dimension}}
			if !r.caller.Managed {
				args["environment"] = r.q.Environment
			}
			p.Actions = append(p.Actions, NextAction{Operation: "fabric.collect.preview", Arguments: args, Reason: g.Code, Permissions: []string{"read"}})
		}
	}
}

func (r *reader) explain(ctx context.Context, db *sql.DB) error {
	key, err := r.deviceKey(r.q.Evidence)
	if err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, `SELECT observation_id,dimension,observed_at,quality,identity FROM fabric_evidence_refs WHERE collection_id=? AND device_key=? AND observation_id IS NOT NULL AND quality!='not_applicable'`, r.q.Collection, key)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ref EvidenceRef
		var raw string
		if err := rows.Scan(&raw, &ref.Dimension, &ref.ObservedAt, &ref.Quality, &ref.Identity); err != nil {
			return err
		}
		if r.evidenceID(key, raw) == r.q.Evidence {
			r.attach(key, raw, ref)
			if ref.Quality != "complete" {
				r.gap(Gap{Code: "observation_incomplete", Dimension: ref.Dimension, Subject: r.deviceID(key)})
			}
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return environment.ErrReplayUnavailable
}

func (r *reader) attach(key, raw string, ref EvidenceRef) []string {
	if raw == "" {
		return []string{}
	}
	if ref.Collection == "" {
		ref.Collection = r.q.Collection
	}
	ref.Device = r.deviceID(key)
	ref.ID = r.evidenceID(key, raw)
	for _, e := range r.page.Evidence {
		if e.ID == ref.ID {
			return []string{ref.ID}
		}
	}
	ref.Freshness = "unknown"
	if t, err := time.Parse(time.RFC3339Nano, ref.ObservedAt); err == nil && !t.After(r.now) {
		ref.Freshness = "fresh"
		window := riskMaxAge
		if ref.Dimension == string(routeDimension) {
			window = r.q.routeTTL()
		}
		if r.now.Sub(t) > window {
			ref.Freshness = "stale"
		}
	}
	r.page.Evidence = append(r.page.Evidence, ref)
	return []string{ref.ID}
}

type objectRow struct {
	key, subject, kind, detail, perm string
	scope                            Scope
}

func (o *objectRow) scan() []any {
	return []any{&o.key, &o.subject, &o.kind, &o.scope.Region, &o.scope.VRF, &o.scope.VLAN, &o.scope.VNI, &o.detail, &o.perm}
}

func (r *reader) publish(o objectRow) ObjectRef {
	out := ObjectRef{Kind: o.kind, Scope: o.scope}
	out.Scope.Device = r.deviceID(o.key)
	out.ID = out.Scope.Device
	if o.kind != "switch" {
		out.ID = r.objectID(o.key, o.subject)
		if r.reviewKeys != nil {
			r.reviewKeys[out.ID] = o.key + "\x00" + o.subject
		}
	}
	if o.perm == "" || op.IsIdentityField(o.perm) && r.caller.Fields[o.perm] {
		out.Name = o.detail
	}
	return out
}

const objectColumns = "o.device_key,o.subject,o.kind,o.region,o.vrf,o.vlan,o.vni,o.detail,o.permission"

func (r *reader) factFields() (string, string) {
	fields := []string{""}
	for _, f := range op.IdentityFields() {
		if r.caller.Fields[f] {
			fields = append(fields, f)
		}
	}
	b, _ := json.Marshal(fields)
	clause := " AND f.permission IN (SELECT value FROM json_each(?))"
	switch r.action {
	case "bgp.peer":
		clause += " AND o.kind='bgp_peer'"
	case "ospf.neighbor":
		clause += " AND o.kind='ospf_adjacency'"
	case "interface.inspect":
		clause += " AND o.kind='interface'"
	case "portchannel.inspect":
		clause += " AND o.kind IN ('port_channel','port_channel_member') AND f.dimension='port_channels'"
	case "capacity.inspect":
		clause += " AND o.kind='capacity'"
	case "segment.inspect":
		clause += " AND o.kind IN ('vlan','svi','l2_vni','l3_vni')"
	case "nve.peer":
		clause += " AND o.kind='nve_peer'"
	case "vpc.inspect":
		clause += " AND f.dimension IN ('vpc','port_channels')"
	}
	return clause, string(b)
}

// Only fixed SQL fragments determine identifiers. Bind every request value.
func (r *reader) statement(seq int64) (string, []any, error) {
	q := r.q
	base := "fabric_objects o"
	cols := "o.seq," + objectColumns
	alias := "o"
	var filters string
	args := []any{q.Collection, r.selection(), seq}
	filter := func(field string, v any) { filters += " AND " + field + "=?"; args = append(args, v) }
	switch r.action {
	case "object.resolve":
		filters, args = r.objectLookup(args)
		if q.Kind != "" {
			filter("o.kind", q.Kind)
		}
	case "fact.list", "bgp.peer", "ospf.neighbor", "interface.inspect", "portchannel.inspect", "capacity.inspect", "segment.inspect", "nve.peer", "vpc.inspect":
		base = "fabric_facts f JOIN fabric_objects o USING(collection_id,subject)"
		alias = "f"
		cols = "f.seq," + objectColumns + ",f.attribute,f.value"
		if len(q.Fields) > 0 {
			b, _ := json.Marshal(q.Fields)
			filters += " AND f.attribute IN (SELECT value FROM json_each(?))"
			args = append(args, string(b))
		}
		if q.Attribute != "" {
			filter("f.attribute", q.Attribute)
		}
		clause, fields := r.factFields()
		filters += clause
		args = append(args, fields)
	case "relation.list", "endpoint.attachments", "evpn.route":
		base = "fabric_relations f JOIN fabric_objects o USING(collection_id,subject) JOIN fabric_objects t ON t.collection_id=f.collection_id AND t.subject=f.target AND t.device_key=o.device_key"
		alias = "f"
		cols = "f.seq," + objectColumns + ",f.predicate," + strings.ReplaceAll(objectColumns, "o.", "t.")
		if q.Predicate != "" {
			filter("f.predicate", q.Predicate)
		}
		if r.action == "evpn.route" {
			filters += " AND o.kind='evpn_route'"
		}
		if r.action == "endpoint.attachments" {
			filters += " AND o.kind='endpoint' AND f.dimension='macs'"
		}
	case "risk.evaluate", "risk.list", "diagnose":
		base = "fabric_evaluations f JOIN fabric_objects o USING(collection_id,subject)"
		alias = "f"
		cols = "f.seq," + objectColumns + ",f.rule,f.status,f.severity"
		filters, args = r.riskFilters(args)
	default:
		return "", nil, op.ErrArguments
	}
	scope, args := r.scopeFilter(args)
	filters += scope
	query := "SELECT " + cols + ",coalesce(e.observation_id,''),e.dimension,e.observed_at,e.quality,e.identity FROM " + base +
		" JOIN fabric_evidence_refs e ON e.collection_id=o.collection_id AND e.device_key=o.device_key AND e.dimension=" + alias + ".dimension WHERE " + alias + ".collection_id=? AND (? IS NULL OR o.device_key IN (SELECT value FROM json_each(?2))) AND " + alias + ".seq>?" + filters + " ORDER BY " + alias + ".seq LIMIT ?"
	return query, append(args, r.limit+1), nil
}

func (r *reader) objectLookup(args []any) (string, []any) {
	if value, permission := lookupValue(r.q); value != "" {
		v, _ := json.Marshal(value)
		return ` AND ((o.detail=? AND o.permission=?) OR EXISTS(SELECT 1 FROM fabric_facts l WHERE l.collection_id=o.collection_id AND l.subject=o.subject AND l.attribute=? AND l.permission=? AND l.value=?))`, append(args, value, permission, permission, permission, string(v))
	}
	return "", args
}

func (r *reader) riskFilters(args []any) (string, []any) {
	q := r.q
	var filters string
	filter := func(field string, v any) { filters += " AND " + field + "=?"; args = append(args, v) }
	filter("f.evaluation_id", r.page.Evaluation)
	if r.action != "risk.evaluate" {
		filters += " AND f.status IN ('fail','unknown')"
	}
	if q.Scenario != "" {
		filters += " AND f.rule IN (SELECT value FROM json_each(?))"
		args = append(args, scenarioRules(q.Scenario))
	}
	if q.Rule != "" {
		filter("f.rule", q.Rule)
	}
	if q.Severity != "" {
		filter("f.severity", q.Severity)
	}
	return filters, args
}

func (r *reader) scopeFilter(args []any) (string, []any) {
	q := r.q
	var filters string
	filter := func(field string, v any) { filters += " AND " + field + "=?"; args = append(args, v) }
	if r.subject != "" {
		if r.action == "relation.list" {
			filters += " AND (o.subject=? OR t.subject=?)"
			args = append(args, r.subject, r.subject)
		} else {
			filter("o.subject", r.subject)
		}
	}
	var fields []string
	var values []any
	if q.VRF != "" {
		fields = append(fields, "vrf=?")
		values = append(values, q.VRF)
	}
	if q.VLAN != 0 {
		fields = append(fields, "vlan=?")
		values = append(values, q.VLAN)
	}
	if q.VNI != 0 {
		fields = append(fields, "vni=?")
		values = append(values, q.VNI)
	}
	if len(fields) > 0 {
		filters += " AND ((o." + strings.Join(fields, " AND o.") + ")"
		args = append(args, values...)
		if r.action == "relation.list" {
			filters += " OR (t." + strings.Join(fields, " AND t.") + ")"
			args = append(args, values...)
		}
		filters += ")"
	}
	return filters, args
}

func (r *reader) records(ctx context.Context, db *sql.DB) error {
	seq, err := r.position()
	if err != nil {
		return err
	}
	sqlText, args, err := r.statement(seq)
	if err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return fmt.Errorf("fabric: read projection: %w", err)
	}
	defer rows.Close()
	var from, to objectRow
	var a, b, c, raw string
	var ref EvidenceRef
	fields := append([]any{&seq}, from.scan()...)
	switch r.action {
	case "object.resolve":
	case "relation.list", "endpoint.attachments", "evpn.route":
		fields = append(append(fields, &a), to.scan()...)
	case "risk.list", "risk.evaluate", "diagnose":
		fields = append(fields, &a, &b, &c)
	default:
		fields = append(fields, &a, &b)
	}
	fields = append(fields, &raw, &ref.Dimension, &ref.ObservedAt, &ref.Quality, &ref.Identity)
	used := 0
	for n := 0; rows.Next(); n++ {
		if n >= r.limit || used >= 48<<10 {
			r.page.NextCursor = r.cursor(seq)
			break
		}
		if err := rows.Scan(fields...); err != nil {
			return err
		}
		subject := r.publish(from)
		ids := r.attach(from.key, raw, ref)
		used += len(subject.Name) + len(subject.Scope.Region) + len(subject.Scope.VRF) + len(b) + len(to.detail) + 720
		switch r.action {
		case "object.resolve":
			r.page.Objects = append(r.page.Objects, subject)
		case "relation.list", "endpoint.attachments", "evpn.route":
			r.page.Relations = append(r.page.Relations, Relation{ID: r.rowID(seq), Source: "observed", From: subject, Predicate: a, To: r.publish(to), EvidenceIDs: ids})
		case "risk.list", "risk.evaluate", "diagnose":
			r.page.Findings = append(r.page.Findings, Finding{Rule: a, Subject: subject, Verdict: b, Severity: c, EvidenceIDs: ids})
		default:
			var val any
			if err := json.Unmarshal([]byte(b), &val); err != nil {
				return environment.ErrReplayUnavailable
			}
			r.page.Facts = append(r.page.Facts, Fact{ID: r.rowID(seq), Subject: subject, Attribute: a, Value: val, Source: "observed", EvidenceIDs: ids})
		}
	}
	return rows.Err()
}

func (r *reader) rowID(seq int64) string {
	return r.token("row", fmt.Sprint(r.q.Collection, "/", r.action, "/", seq))
}

// support attaches secondary dimensions after the page cursor has closed.
// The read-only VFS uses just one connection, so nested queries during a
// rows.Next loop would deadlock. Reuse the already authorized member set.
func (r *reader) support(ctx context.Context, db *sql.DB, collection string, keys []string) error {
	needed := r.requiredSupport(collection)
	if len(needed) == 0 {
		return nil
	}
	var deps [][2]string
	for _, key := range keys {
		for dim := range needed[r.devices[key]] {
			deps = append(deps, [2]string{key, dim})
		}
	}
	if len(deps) == 0 {
		return nil
	}
	rawDeps, err := json.Marshal(deps)
	if err != nil {
		return err
	}
	// Keep the small page of authorized dependencies on the outer side.
	// Otherwise SQLite may rescan the JSON array for every row in a batch.
	rows, err := db.QueryContext(ctx, `SELECT e.device_key,e.dimension,coalesce(e.observation_id,''),e.observed_at,e.quality,e.identity
 FROM json_each(?) j CROSS JOIN fabric_evidence_refs e ON e.device_key=json_extract(j.value,'$[0]')
 AND e.dimension=json_extract(j.value,'$[1]') WHERE e.collection_id=? ORDER BY e.device_key,e.dimension`, string(rawDeps), collection)
	if err != nil {
		return err
	}
	defer rows.Close()
	r.page.Evidence = slices.Grow(r.page.Evidence, len(deps))
	ref := EvidenceRef{Collection: collection}
	var key, raw string
	for rows.Next() {
		if err := rows.Scan(&key, &ref.Dimension, &raw, &ref.ObservedAt, &ref.Quality, &ref.Identity); err != nil {
			return err
		}
		ids := r.attach(key, raw, ref)
		for _, dst := range needed[r.devices[key]][ref.Dimension] {
			*dst = append(*dst, ids...)
		}
	}
	return rows.Err()
}

// Group the public result rows by device and dimension. Each evidence
// reference is fetched once even when several resources depend on it.
func (r *reader) requiredSupport(collection string) map[string]map[string][]*[]string {
	primary := make(map[string]bool, len(r.page.Evidence))
	for _, ref := range r.page.Evidence {
		if ref.Collection == collection {
			primary[ref.ID] = true
		}
	}
	needed := map[string]map[string][]*[]string{}
	need := func(deviceID, dimension string, ids *[]string) {
		if needed[deviceID] == nil {
			needed[deviceID] = map[string][]*[]string{}
		}
		needed[deviceID][dimension] = append(needed[deviceID][dimension], ids)
	}
	for i := range r.page.Findings {
		f := &r.page.Findings[i]
		if r.action == "risk.compare" && !slices.ContainsFunc(f.EvidenceIDs, func(id string) bool { return primary[id] }) {
			continue
		}
		policy := r.page.Policy
		if collection != r.page.Collection {
			policy = r.page.BeforePolicy
		}
		d := extraEvidence(f.Rule, policy)
		if r.sameBatch && d == "" {
			d = extraEvidence(f.Rule, r.page.BeforePolicy)
		}
		if d != "" {
			need(f.Subject.Scope.Device, string(d), &f.EvidenceIDs)
		}
		for _, dim := range capacityDimensions(f.Subject) {
			need(f.Subject.Scope.Device, string(dim), &f.EvidenceIDs)
		}
	}
	for i := range r.page.Facts {
		f := &r.page.Facts[i]
		if f.Subject.Kind == "capacity" {
			f.Source = "derived"
			if f.Attribute == "used" || strings.HasPrefix(f.Attribute, "ports_") {
				for _, dim := range capacityDimensions(f.Subject) {
					need(f.Subject.Scope.Device, string(dim), &f.EvidenceIDs)
				}
			}
		}
	}
	return needed
}

func (r *reader) collectMissing(ctx context.Context, db *sql.DB, query string, args []any) error {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var dim string
		if err := rows.Scan(&dim); err != nil {
			return err
		}
		r.missing = append(r.missing, dim)
	}
	return rows.Err()
}
