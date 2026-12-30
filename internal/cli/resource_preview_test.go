package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/netops/v2/evidence"
)

func ownedResourceSnapshot(t *testing.T, e *env, src string) string {
	t.Helper()
	id := importNamedCaptureFixture(t, e, src, map[string]string{
		"198.51.100.11": "DC1-LEF01", "198.51.100.12": "DC1-LEF02", "192.0.2.8": "OOB01",
	})
	setResourceOwner(t, *e, "cli")
	return id
}

func setResourceOwner(t *testing.T, e env, owner string) {
	t.Helper()
	file := filepath.Join(e.home, ".gatework", "environments", "fixture.yml")
	if err := os.WriteFile(file, []byte("inventory: fixture-devices.yml\nexecution_owner: "+owner+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
}

func resourcePreviewDigest(t *testing.T, raw string) string {
	t.Helper()
	var doc struct {
		Result struct {
			PreviewDigest evidence.Digest `json:"preview_digest"`
			Confirmed     bool
		}
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || !doc.Result.PreviewDigest.Valid() || doc.Result.Confirmed {
		t.Fatalf("expected a preview digest: %v %s", err, raw)
	}
	return string(doc.Result.PreviewDigest)
}

// Both calls use the same registered environment and its inventory generation.
func runResourceSave(t *testing.T, args ...string) string {
	t.Helper()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	args = slices.Clone(args)
	if i := slices.Index(args, "<capture>"); i >= 0 {
		args[i], args[i+1] = "--snapshot", ownedResourceSnapshot(t, &e, args[i+1])
	}
	var preview []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--revision", "--idempotency-key":
			i++
		case "--save", "--json":
		default:
			preview = append(preview, args[i])
		}
	}
	if code := runFixture(t, append(preview, "--json"), e); code != ExitOK {
		t.Fatalf("preview %d %s %s", code, out.String(), diag.String())
	}
	args = append(args, "--confirm", resourcePreviewDigest(t, out.String()))
	out.Reset()
	if code := runFixture(t, args, e); code != ExitOK {
		t.Fatalf("save %d %s %s", code, out.String(), diag.String())
	}
	return out.String()
}

func TestResourceRejectsDifferentRequestOrTarget(t *testing.T) {
	t.Parallel()
	path, other := intentCopy(t), intentCopy(t)
	revision := intentRevision(t, path)
	base := []string{"tenant", "add", "--intent", path, "--region", "dc1", "--name", "DMZ", "--json"}
	confirm := resourcePreviewDigest(t, runOK(t, base...))
	for _, edit := range []func([]string) []string{
		func(a []string) []string { a[3] = other; return a },
		func(a []string) []string { a[7] = "NEW"; return a },
		func(a []string) []string { return append(a, "--ttl", "30m") },
	} {
		args := append(edit(slices.Clone(base)), "--save", "--revision", revision, "--confirm", confirm, "--idempotency-key", "drift")
		if code, out, _ := runCLI(t, args...); code != ExitIncomplete || !strings.Contains(out, "preview_changed") {
			t.Fatalf("accepted changed request: %d %s", code, out)
		}
	}
	for _, file := range []string{path, other} {
		if _, err := os.Stat(file + ".bak"); !os.IsNotExist(err) || intentRevision(t, file) != revision {
			t.Fatal("preview drift wrote the intent or backup")
		}
	}
}

func TestResourceRejectsChangedWiringSnapshotOrOwner(t *testing.T) {
	t.Parallel()
	path, src := assignmentFixture(t)
	_, changed := assignmentFixture(t)
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	id := ownedResourceSnapshot(t, &e, src)
	other := ownedResourceSnapshot(t, &e, changed)
	if other == id {
		t.Fatal("expected different snapshot evidence")
	}
	file := filepath.Join(t.TempDir(), "wiring.yaml")
	wire := func(name string) {
		t.Helper()
		raw := "links:\n  - id: l1\n    server: " + name + "\n    kind: port\n    mode: access\n    vlans: '100'\n    members:\n      - {switch: DC1-LEF01, port: auto}\n"
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	wire("APP01")
	args := []string{"assign", "--file", file, "--snapshot", id, "--json", "--intent", path, "-o", t.TempDir()}
	if code := runFixture(t, args, e); code != ExitOK {
		t.Fatal(code, out.String(), diag.String())
	}
	confirm := resourcePreviewDigest(t, out.String())
	revision := intentRevision(t, path)
	args = append(args, "--save", "--revision", revision, "--confirm", confirm, "--idempotency-key", "APP01")
	refuse := func(reason string) {
		t.Helper()
		out.Reset()
		diag.Reset()
		if code := runFixture(t, args, e); code != ExitIncomplete || !strings.Contains(out.String(), reason) {
			t.Fatalf("expected %s, got %d %s %s", reason, code, out.String(), diag.String())
		}
		if files, err := os.ReadDir(filepath.Dir(path)); err != nil || len(files) != 1 || intentRevision(t, path) != revision {
			t.Fatalf("unexpected write after %s: %v %v", reason, files, err)
		}
	}
	wire("APP02")
	refuse("preview_changed")
	wire("APP01")
	args[4] = other
	refuse("preview_changed")
	args[4] = id
	setResourceOwner(t, e, "motor")
	refuse("preview_changed")
	setResourceOwner(t, e, "")
	refuse("owner_unconfirmed")
	setResourceOwner(t, e, "cli")
	out.Reset()
	if code := runFixture(t, args, e); code != ExitOK || !strings.Contains(out.String(), confirm) {
		t.Fatalf("restored request did not save: %d %s %s", code, out.String(), diag.String())
	}
}

func TestResourcePreviewOwnerHandoff(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		owner, action, want string
	}{
		{"cli", "preview", "CLI"},
		{"motor", "preview", "Motor"},
		{"mixed", "owner_unconfirmed", "拆分"},
		{"", "owner_unconfirmed", "未绑定"},
	} {
		b := &review.Bundle{ExecutionOwner: tc.owner, Items: []*review.Item{{}}}
		h := previewHandoff(&review.Provisioned{Bundle: b})
		if h.Owner != tc.owner || h.Action != tc.action || !strings.Contains(h.Message, tc.want) {
			t.Fatalf("wrong handoff for %s: %+v", tc.owner, h)
		}
	}
}
