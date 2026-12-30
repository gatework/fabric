package operator_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/evidence"
)

func TestResourceOperations(t *testing.T) {
	t.Parallel()
	names := []string{"assign", "network.add", "network.remove", "tenant.add", "switch.add", "switch.remove", "port.release"}
	found := 0
	for _, op := range operator.OperationsForEnvironment("lab", t.TempDir()) {
		name := strings.TrimSuffix(strings.TrimPrefix(op.ID, "fabric."), ".save")
		if !slices.Contains(names, name) {
			continue
		}
		found++
		save := strings.HasSuffix(op.ID, ".save")
		flags := op.InputSchema["properties"].(map[string]any)
		required, _ := op.InputSchema["required"].([]string)
		if save != slices.Contains(op.Route, "--save") || save != slices.Contains(required, "revision") || save != slices.Contains(required, "confirm") || save != (flags["confirm"] != nil) || save != (flags["idempotency-key"] != nil) || save != (op.Effect == "plan+save") || !save && op.Effect != "read" || flags["save"] != nil {
			t.Fatalf("invalid %s contract %v %v %v", op.ID, op.Route, op.Effect, op.InputSchema)
		}
		if name == "assign" {
			for _, key := range []string{"network", "server", "dual", "vpc-domain", "plane", "region", "tenant", "vlan", "snapshot"} {
				if flags[key] == nil {
					t.Errorf("%s missing %q", op.ID, key)
				}
			}
			schema, err := json.Marshal(op.OutputSchema)
			if err != nil || !bytes.Contains(schema, []byte("recommendation")) || !bytes.Contains(schema, []byte("handoff")) {
				t.Fatalf("missing recommendation %s %v", schema, err)
			}
		}
	}
	if found != 2*len(names) {
		t.Fatalf("found %d resource routes", found)
	}
}

func TestResourceIntentAuthorityAndNativeOutput(t *testing.T) {
	home, artifacts := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	formal := filepath.Join(home, "intent.yaml")
	original, err := os.ReadFile("../testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		value, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	write(formal, original)
	write(filepath.Join(artifacts, "draft.yaml"), bytes.Replace(original, []byte("name: dc1"), []byte("name: proposed"), 1))
	settings := filepath.Join(home, "fabric.yml")
	write(settings, []byte("environment: lab\nintent: intent.yaml\n"))
	t.Setenv("FABRIC_CONFIG", settings)

	run := func(environment, id string, args map[string]any, ok bool) (json.RawMessage, []string) {
		t.Helper()
		for _, item := range operator.OperationsForEnvironment(environment, artifacts) {
			if item.ID != "fabric."+id {
				continue
			}
			doc, err := item.Invoke(t.Context(), args)
			if err != nil || (doc["status"] == "ok") != ok {
				t.Fatalf("%s %s: %v, %v", environment, id, doc, err)
			}
			raw, err := json.Marshal(doc["result"])
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte(home)) || bytes.Contains(raw, []byte(artifacts)) {
				t.Fatalf("%s exposed a server path: %s", id, raw)
			}
			if bytes.Contains(raw, []byte("intent_changed")) {
				issues, err := json.Marshal(doc["issues"])
				if err != nil || !bytes.Contains(issues, []byte(`"code":"intent_changed"`)) {
					t.Fatalf("%s omitted the stale revision issue: %s", id, issues)
				}
			}
			refs, _ := doc["artifacts"].([]string)
			return raw, refs
		}
		t.Fatalf("missing operation fabric.%s", id)
		return nil, nil
	}

	draft := map[string]any{"region": "proposed", "name": "NEW", "intent": "draft.yaml"}
	if result, _ := run("lab", "tenant.add", draft, true); !bytes.Contains(result, []byte(`"dry_run":true`)) {
		t.Fatalf("unexpected preview: %s", result)
	}
	revision := string(evidence.DigestOf(original))
	draft["revision"], draft["confirm"] = revision, revision
	run("lab", "tenant.add.save", draft, false)
	run("lab", "network.remove.save", map[string]any{"region": "dc1", "vlan": 65536 + 200, "revision": revision, "confirm": revision}, false)
	change := map[string]any{"region": "dc1", "name": "NEW"}
	result, _ := run("lab", "network.add", change, true)
	var preview struct {
		Revision      string
		PreviewDigest string `json:"preview_digest"`
	}
	if err := json.Unmarshal(result, &preview); err != nil || preview.Revision != revision {
		t.Fatalf("preview returned wrong revision: %s", result)
	}
	run("lab", "network.add.save", change, false)
	change["revision"] = preview.Revision
	run("lab", "network.add.save", change, false)
	change["confirm"] = revision
	changed, _ := run("lab", "network.add.save", change, false)
	if !bytes.Contains(changed, []byte("preview_changed")) {
		t.Fatalf("missing drift refusal %s", changed)
	}
	change["confirm"] = preview.PreviewDigest
	run("other", "network.add.save", change, false)
	if _, err := os.Stat(formal + ".bak"); !os.IsNotExist(err) || !bytes.Equal(read(formal), original) {
		t.Fatal("a preview or refused save modified the formal intent")
	}
	result, _ = run("lab", "network.add.save", change, true)
	if !bytes.Contains(result, []byte(`"saved":true`)) || bytes.Contains(result, []byte("plan_path")) ||
		!bytes.Equal(read(formal+".bak"), original) || !bytes.Contains(read(formal), []byte("NEW")) {
		t.Fatalf("save failed to commit the formal intent: %s", result)
	}
	first := read(formal)
	var saved, replay struct {
		PreviewDigest string `json:"preview_digest"`
		Confirmed     bool
		Request       string `json:"request_id"`
		Digest        string `json:"intent_digest"`
		Committed     bool   `json:"committed"`
	}
	if err := json.Unmarshal(result, &saved); err != nil || saved.Request == "" || !saved.Committed || !saved.Confirmed || saved.PreviewDigest != preview.PreviewDigest {
		t.Fatalf("missing save receipt %s", result)
	}
	result, _ = run("lab", "network.add.save", change, true)
	if json.Unmarshal(result, &replay) != nil || replay != saved || !bytes.Equal(read(formal), first) || !bytes.Equal(read(formal+".bak"), original) {
		t.Fatalf("retry duplicated an auto-allocation or changed the backup: %s", result)
	}
	// An operator can edit the authoritative file outside the service between
	// preview and save. Even a byte-only change invalidates the old review.
	current := string(evidence.DigestOf(first))
	edited := append(bytes.Clone(first), []byte("\n# revised by operator\n")...)
	write(formal, edited)
	result, _ = run("lab", "assign.save", map[string]any{"switch": "DC1-LEF01", "port": "Eth1/8", "vlans": "100", "revision": current, "confirm": preview.PreviewDigest}, false)
	if !bytes.Contains(result, []byte("intent_changed")) || !bytes.Equal(read(formal), edited) || !bytes.Equal(read(formal+".bak"), original) {
		t.Fatalf("stale assignment changed the formal intent or backup: %s", result)
	}
	var previous string
	for range 2 {
		result, refs := run("lab", "switch.day0", map[string]any{"name": "DC1-LEF01"}, true)
		if len(refs) != 1 || !filepath.IsLocal(refs[0]) || filepath.Ext(refs[0]) != ".cfg" || refs[0] == previous {
			t.Fatalf("unexpected day-0 reference: %v", refs)
		}
		previous = refs[0]
		if !strings.Contains(string(result), refs[0]) || !bytes.Contains(read(filepath.Join(artifacts, refs[0])), []byte("hostname DC1-LEF01")) {
			t.Fatalf("missing native configuration: %s", result)
		}
	}
}
