-- Private, derived only. Never registered as an exportable projection.
CREATE TABLE IF NOT EXISTS fabric_batches(
 collection_id TEXT PRIMARY KEY REFERENCES collections ON DELETE CASCADE,
 version INTEGER NOT NULL, evaluation_id TEXT NOT NULL UNIQUE,
 member_count INTEGER NOT NULL DEFAULT 0, gap_count INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fabric_evidence_refs(
 collection_id TEXT NOT NULL, device_key TEXT NOT NULL, dimension TEXT NOT NULL,
 observation_id TEXT, observed_at TEXT NOT NULL, quality TEXT NOT NULL, identity TEXT NOT NULL, reason TEXT NOT NULL,
 PRIMARY KEY(collection_id,device_key,dimension),
 FOREIGN KEY(collection_id,device_key) REFERENCES members ON DELETE CASCADE,
 FOREIGN KEY(collection_id,device_key,observation_id) REFERENCES observations(collection_id,device_key,observation_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS fabric_quality ON fabric_evidence_refs(collection_id,quality,dimension,device_key);
CREATE TABLE IF NOT EXISTS fabric_objects(
 seq INTEGER PRIMARY KEY, collection_id TEXT NOT NULL, device_key TEXT NOT NULL,
 subject TEXT NOT NULL, kind TEXT NOT NULL, region TEXT NOT NULL, vrf TEXT NOT NULL, vlan INTEGER NOT NULL, vni INTEGER NOT NULL,
 detail TEXT NOT NULL, permission TEXT NOT NULL, dimension TEXT NOT NULL,
 UNIQUE(collection_id,subject),
 FOREIGN KEY(collection_id,device_key) REFERENCES members ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS fabric_kind ON fabric_objects(collection_id,kind,seq);
CREATE INDEX IF NOT EXISTS fabric_scope ON fabric_objects(collection_id,region,vrf,vni,vlan);
CREATE INDEX IF NOT EXISTS fabric_device ON fabric_objects(collection_id,device_key,subject);
CREATE TABLE IF NOT EXISTS fabric_facts(
 seq INTEGER PRIMARY KEY, collection_id TEXT NOT NULL, subject TEXT NOT NULL, dimension TEXT NOT NULL,
 attribute TEXT NOT NULL, value TEXT NOT NULL, permission TEXT NOT NULL,
 FOREIGN KEY(collection_id,subject) REFERENCES fabric_objects(collection_id,subject) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS fabric_attribute ON fabric_facts(collection_id,subject,attribute);
CREATE INDEX IF NOT EXISTS fabric_facts_page ON fabric_facts(collection_id,seq);
CREATE TABLE IF NOT EXISTS fabric_relations(
 seq INTEGER PRIMARY KEY, collection_id TEXT NOT NULL, subject TEXT NOT NULL, dimension TEXT NOT NULL,
 predicate TEXT NOT NULL, target TEXT NOT NULL,
 FOREIGN KEY(collection_id,subject) REFERENCES fabric_objects(collection_id,subject) ON DELETE CASCADE,
 FOREIGN KEY(collection_id,target) REFERENCES fabric_objects(collection_id,subject) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS fabric_from ON fabric_relations(collection_id,subject,predicate);
CREATE INDEX IF NOT EXISTS fabric_to ON fabric_relations(collection_id,target,predicate);
CREATE INDEX IF NOT EXISTS fabric_edges_page ON fabric_relations(collection_id,seq);
CREATE TABLE IF NOT EXISTS fabric_evaluations(
 seq INTEGER PRIMARY KEY, collection_id TEXT NOT NULL, evaluation_id TEXT NOT NULL, subject TEXT NOT NULL,
 dimension TEXT NOT NULL, rule TEXT NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL,
 UNIQUE(evaluation_id,subject,rule),
 FOREIGN KEY(collection_id,subject) REFERENCES fabric_objects(collection_id,subject) ON DELETE CASCADE
);
-- The cascading parent key differs from the evaluation lookup key. Without
-- this index, retirement scans the whole batch for every deleted object.
CREATE INDEX IF NOT EXISTS fabric_eval_subject ON fabric_evaluations(collection_id,subject);
CREATE INDEX IF NOT EXISTS fabric_risk ON fabric_evaluations(evaluation_id,severity,status,seq);
CREATE INDEX IF NOT EXISTS fabric_risk_page ON fabric_evaluations(collection_id,seq);
CREATE INDEX IF NOT EXISTS fabric_eval_page ON fabric_evaluations(evaluation_id,seq);
CREATE INDEX IF NOT EXISTS fabric_gaps ON fabric_evidence_refs(collection_id,device_key,dimension,quality,reason)
 WHERE quality IN ('partial','missing');
