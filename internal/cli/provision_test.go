package cli

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

func intentCopy(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile("../../testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "intent.yaml")
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runOK(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := runFixture(t, args, testEnv(&out, &errb)); code != ExitOK {
		t.Fatalf("%v: code %d\n%s\n%s", args, code, out.String(), errb.String())
	}
	return out.String()
}

func TestNetworkAddPlansAffectedLeaves(t *testing.T) {
	t.Parallel()
	intent, snap, plans := intentCopy(t), snapshotDir(t), t.TempDir()
	out := runOK(t, "network", "add", "--intent", intent, "<capture>", snap, "-o", plans,
		"--region", "dc1", "--name", "db", "--tenant", "PROD", "--switch", "DC1-LEF01,DC1-LEF02", "--gateway", "10.10.60.1/24")
	for _, want := range []string{"新增网络 db：VLAN 2 → L2VNI 10002", "2 台需要变更", "意图已更新"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	body, _ := os.ReadFile(intent)
	in, err := fabric.DecodeIntent(body)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := in.Regions[0].Network(2); !ok || n.Gateway.String() != "10.10.60.1/24" {
		t.Errorf("network not written: %+v", n)
	}
	if _, err := os.Stat(intent + ".bak"); err != nil {
		t.Errorf("no backup: %v", err)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	t.Parallel()
	intent := intentCopy(t)
	before, _ := os.ReadFile(intent)
	runOK(t, "tenant", "add", "--intent", intent, "--region", "dc1", "--name", "DMZ", "--dry-run")
	after, _ := os.ReadFile(intent)
	if !bytes.Equal(before, after) {
		t.Error("dry run changed the intent")
	}
}

func TestPortAssignAndRelease(t *testing.T) {
	t.Parallel()
	intent, snap := assignmentFixture(t)
	before, err := os.ReadFile(intent)
	if err != nil {
		t.Fatal(err)
	}
	preview := runOK(t, "assign", "--intent", intent, "<capture>", snap, "--switch", "DC1-LEF01", "--port", "Ethernet1/8", "--vlans", "100")
	after, err := os.ReadFile(intent)
	if err != nil || !bytes.Equal(before, after) || !strings.Contains(preview, "预览") {
		t.Fatalf("port preview changed intent or returned no preview: %v %s", err, preview)
	}
	out := runOK(t, "assign", "--save", "--intent", intent, "<capture>", snap, "-o", t.TempDir(),
		"--member", "DC1-LEF01:Eth1/8", "--member", "DC1-LEF02:Eth1/8",
		"--vlans", "100,101", "--mode", "trunk", "--description", "APP-07")
	if !strings.Contains(out, "Po1") || !strings.Contains(out, "DC1-LEF02") {
		t.Errorf("assign output:\n%s", out)
	}
	out = runOK(t, "port", "release", "--intent", intent, "<capture>", snap, "-o", t.TempDir(), "--switch", "DC1-LEF02", "--port", "Ethernet1/8")
	if !strings.Contains(out, "回收 vpc port-channel1") {
		t.Errorf("release output:\n%s", out)
	}
	free := runOK(t, "port", "free", "--intent", intent, "<capture>", snap, "--switch", "DC1-LEF01")
	if !strings.Contains(free, "Ethernet1/8") || strings.Contains(free, "Ethernet1/49") {
		t.Errorf("free output:\n%s", free)
	}
}

func TestSwitchAddAndDay0(t *testing.T) {
	t.Parallel()
	intent := intentCopy(t)
	out := runOK(t, "switch", "add", "--intent", intent, "--region", "dc1", "--name", "DC1-LEF03",
		"--mgmt", "198.51.100.13", "--role", "leaf", "--uplink", "Ethernet1/49=DC1-SPN01:Ethernet1/3")
	if !strings.Contains(out, "router-id = 10.0.0.2") || !strings.Contains(out, "新增互联") {
		t.Errorf("add output:\n%s", out)
	}
	day0 := runOK(t, "switch", "day0", "--intent", intent, "--name", "DC1-LEF03")
	for _, want := range []string{"hostname DC1-LEF03", "ip address 10.1.0.5/30", "interface Vlan100"} {
		if !strings.Contains(day0, want) {
			t.Errorf("day-0 lacks %q", want)
		}
	}
	file := filepath.Join(t.TempDir(), "day0.cfg")
	reply := runOK(t, "switch", "day0", "--intent", intent, "--name", "DC1-LEF03", "--format", "json", "--output", file)
	var receipt struct {
		Result struct {
			Path  string
			Bytes int
		}
	}
	if err := json.Unmarshal([]byte(reply), &receipt); err != nil || receipt.Result.Path != file || receipt.Result.Bytes != len(day0) {
		t.Fatalf("day-0 receipt: %s (%v)", reply, err)
	}
	body, err := os.ReadFile(file)
	if err != nil || string(body) != day0 {
		t.Fatalf("day-0 export differs: %v", err)
	}
	var o, eb bytes.Buffer
	if code := runFixture(t, []string{"switch", "add", "--intent", intent, "--region", "dc1", "--name", "DC1-LEF03", "--mgmt", "198.51.100.14"}, testEnv(&o, &eb)); code == ExitOK {
		t.Error("duplicate switch accepted")
	}
}

func TestRefusedPlanLeavesIntentUntouched(t *testing.T) {
	t.Parallel()
	intent, plans := intentCopy(t), t.TempDir()
	original, err := os.ReadFile(intent)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"change", "--plan", "--plans", plans},
		{"assign", "--save", "--member", "DC1-LEF01:Eth1/2", "--member", "DC1-LEF02:Eth1/2", "--vlans", "100,300", "--mode", "trunk", "-o", plans},
	} {
		var out, diag bytes.Buffer
		code := runFixture(t, append(args, "--intent", intent, "<capture>", snapshotDir(t), "--json"), testEnv(&out, &diag))
		if code != ExitIncomplete || !json.Valid(out.Bytes()) || args[0] == "change" && !strings.Contains(out.String(), "refused") {
			t.Fatalf("refused %s: exit %d, stdout %q, stderr %q", args[0], code, out.String(), diag.String())
		}
	}
	body, err := os.ReadFile(intent)
	if err != nil || !bytes.Equal(body, original) {
		t.Fatalf("refusal changed intent: %v", err)
	}
	entries, err := os.ReadDir(plans)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unexpected plans after refusal: %v, %v", entries, err)
	}
}

func TestSavedPlanIndexRecovery(t *testing.T) {
	data, plans := t.TempDir(), t.TempDir()
	var out, diagnostic bytes.Buffer
	e := testEnv(&out, &diagnostic)
	e.home = t.TempDir()
	e.environ = map[string]string{"GATEWORK_DATA_HOME": data, "GATEWORK_ENVIRONMENT": "fixture"}
	args := []string{"network", "add", "--intent", intentCopy(t), "<capture>", snapshotDir(t), "-o", plans, "--region", "dc1", "--name", "db", "--tenant", "PROD", "--switch", "DC1-LEF01,DC1-LEF02", "--gateway", "10.10.60.1/24", "--json"}
	path, err := environment.Path(filepath.Join(data, "v2"), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if code := runFixture(t, append(append([]string(nil), args...), "--dry-run"), e); code != 0 {
		t.Fatal(code, diagnostic.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("preview wrote index: %v", err)
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := runFixture(t, args, e); code == 0 {
		t.Fatal("index failure reported success")
	}
	var doc struct {
		Result struct {
			Plan         string          `json:"plan_id"`
			Code         string          `json:"code"`
			Route        []string        `json:"repair_route"`
			Committed    bool            `json:"committed"`
			Saved        bool            `json:"saved"`
			Indexed      bool            `json:"indexed"`
			NoRetry      bool            `json:"do_not_retry"`
			Phase        string          `json:"phase"`
			Revision     evidence.Digest `json:"revision"`
			IntentDigest evidence.Digest `json:"intent_digest"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.Code != "plan_index_pending" || doc.Result.Plan == "" || len(doc.Result.Route) < 3 {
		t.Fatalf("missing repair receipt: %s %v", out.Bytes(), err)
	}
	result := doc.Result
	if !result.Committed || !result.Saved || result.Indexed || !result.NoRetry || result.Phase != "plan_index" || !result.Revision.Valid() || !result.IntentDigest.Valid() || result.Route[1] != "intent" || result.Route[2] != "repair" {
		t.Fatalf("unverifiable save receipt: %s", out.Bytes())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		out.Reset()
		if code := runFixture(t, append(doc.Result.Route[1:], "--json"), e); code != 0 {
			t.Fatalf("repair: %d %s", code, diagnostic.String())
		}
	}
	if err := environment.Read(t.Context(), path, func(db *sql.DB) error {
		var n int
		err := db.QueryRow("SELECT count(*) FROM v1_plans WHERE plan_id=? AND module='fabric'", doc.Result.Plan).Scan(&n)
		if n != 1 {
			t.Fatalf("plan count: %d", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
