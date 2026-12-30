package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInspectionParameterValidation(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"peers", "--protocol", "isis"}, {"peers", "--layer", "overlay", "--protocol", "ospf"},
		{"gateway", "--vni", "0"}, {"gateway", "--vlan", "4095"}, {"gateway", "--vrf", ""},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			t.Parallel()
			code, _, diag := runCLI(t, args...)
			if code != ExitError || !strings.Contains(diag, args[1]) && !strings.Contains(strings.ToLower(diag), strings.TrimPrefix(args[1], "--")) {
				t.Fatalf("bad arguments %v: %d %q", args, code, diag)
			}
		})
	}
}

func TestInspectionBackupsDoNotProveRuntime(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"peers", "--protocol", "ospf", "--intent", testIntent, "--fabric", "dc1"},
		{"gateway", "--vni", "10100", "--switch", "DC1-LEF01", "--intent", testIntent},
		{"gateway", "--vrf", "PROD", "--vni", "10100"},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			t.Parallel()
			snap := snapshotDir(t)
			code, body, diag := runCLI(t, append(args, "<capture>", snap, "--json")...)
			var out struct{ Result inspectionReport }
			if err := json.Unmarshal([]byte(body), &out); err != nil || code != ExitIncomplete || out.Result.Total == 0 || out.Result.Unknown == 0 {
				t.Fatalf("args=%v exit=%d err=%v diag=%s body=%.600s", args, code, err, diag, body)
			}
			for _, row := range out.Result.Rows {
				if args[0] == "gateway" && row.VNI != 10100 || args[0] == "peers" && row.Protocol != "ospf" {
					t.Fatalf("leaked unwanted row %+v", row)
				}
			}
			code, body, diag = runCLI(t, append(args, "<capture>", snap)...)
			if code != ExitIncomplete || !strings.Contains(body, "待核") || !strings.Contains(body, "下一步") {
				t.Fatalf("exit=%d diag=%s %.600s", code, diag, body)
			}
		})
	}
}

func TestInspectionFailuresOnlyRetainsTotals(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"peers", "gateway"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			snap := snapshotDir(t)
			read := func(view string) inspectionReport {
				t.Helper()
				code, body, diag := runCLI(t, name, "<capture>", snap, "--json", "--intent", testIntent, view)
				var out struct{ Result inspectionReport }
				if err := json.Unmarshal([]byte(body), &out); err != nil || code != ExitIncomplete {
					t.Fatalf("view=%s exit=%d err=%v diag=%s body=%.600s", view, code, err, diag, body)
				}
				return out.Result
			}
			issues, failed := read("--issues"), read("--failures-only")
			if issues.Total != failed.Total || issues.Failed != failed.Failed || issues.Unknown != failed.Unknown ||
				issues.Unknown == 0 || len(issues.Rows) <= len(failed.Rows) || len(failed.Rows) != failed.Failed ||
				issues.Status != failed.Status || issues.Observed != failed.Observed || issues.Differences != failed.Differences {
				t.Fatalf("filter changed summary %d/%d unknown %d/%d fail %d/%d", issues.Total, failed.Total, issues.Unknown, failed.Unknown, issues.Failed, failed.Failed)
			}
			for _, row := range failed.Rows {
				if row.Status != "fail" {
					t.Fatalf("non-failure in failures-only: %+v", row)
				}
			}
			if code, _, _ := runCLI(t, name, "--failures-only", "--issues"); code != ExitError {
				t.Fatalf("accepted conflicting filters: %d", code)
			}
		})
	}
}
