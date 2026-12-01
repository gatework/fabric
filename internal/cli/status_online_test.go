package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHealthReadsStoredEvidence(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.Symlink(snapshotDir(t), filepath.Join(root, "latest")); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(root, "fabric.yml")
	if err := os.WriteFile(settings, []byte("snapshots: .\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"health"} {
		code, out, diagnostic := runCLI(t, name, "--settings", settings, "--json")
		var doc struct {
			Schema string                     `json:"schema"`
			Result map[string]json.RawMessage `json:"result"`
		}
		if code != ExitIncomplete || json.Unmarshal([]byte(out), &doc) != nil || doc.Schema != "fabric.health.v1" ||
			len(doc.Result) != 1 || !bytes.Contains(doc.Result["regions"], []byte("DC1-LEF01")) {
			t.Fatalf("%s offline: code %d, %.180s, %s", name, code, out, diagnostic)
		}
		if code, _, message := runCLI(t, name, "--collect", "--snapshot", root); code != ExitError || !strings.Contains(message, "不能同时使用") {
			t.Errorf("%s conflicting source: %d, %s", name, code, message)
		}
		if code, _, message := runCLI(t, name, "--parallel", "2", "--snapshot", root); code != ExitError || !strings.Contains(message, "需要 --collect") {
			t.Errorf("%s offline host: %d, %s", name, code, message)
		}
	}
}

func TestHealthCollectNoEvidenceReturnsBatch(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		if c, acceptErr := l.Accept(); acceptErr == nil {
			_ = c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	hostKeys := filepath.Join(root, "known_hosts")
	if err := os.WriteFile(hostKeys, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostics bytes.Buffer
	e := testEnv(&out, &diagnostics)
	e.environ = map[string]string{"NC_DEVICE_USERNAME": "test", "NC_DEVICE_PASSWORD": "fixture", "TERM": "dumb"}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	code := run(ctx, []string{"health", "--collect", "--no-settings", "--json", "--select", "127.0.0.1",
		"--collection-dir", root, "--port", port, "--known-hosts", hostKeys, "--login-timeout", "1s"}, e)
	var doc struct {
		Schema string `json:"schema"`
		Result struct {
			Regions []json.RawMessage `json:"regions"`
		} `json:"result"`
		Freshness struct {
			Collection collectedBatch `json:"collection"`
		} `json:"freshness"`
	}
	if code != ExitIncomplete || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Schema != "fabric.health.v1" {
		t.Fatalf("code %d, %s, %s", code, out.String(), diagnostics.String())
	}
	b := doc.Freshness.Collection
	if doc.Result.Regions == nil || len(doc.Result.Regions) != 0 || b.Path == "" || b.Latest != "" || b.Failed != 1 ||
		len(b.Devices) != 1 || b.Devices[0].Error == "" || b.Devices[0].Commands != 0 {
		t.Fatalf("unexpected empty-evidence report %+v", doc.Result)
	}
	for _, text := range []string{"采集目标 1 台", "采集失败", "本批没有可检查的设备回显"} {
		if !strings.Contains(diagnostics.String(), text) {
			t.Errorf("expected %q in %q", text, diagnostics.String())
		}
	}
	settings := filepath.Join(root, "fabric.yml")
	if err := os.WriteFile(settings, []byte("collection_dir: .\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, status, msg := runCLI(t, "collection", "status", "--settings", settings, "--json")
	if code != ExitIncomplete || !strings.Contains(status, b.Path) || !strings.Contains(status, b.Devices[0].Error) {
		t.Fatalf("latest completed attempt: code %d result %s diag %s", code, status, msg)
	}
}
