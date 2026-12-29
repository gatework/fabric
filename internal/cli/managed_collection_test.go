package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/operator"
)

func TestManagedCollectionPreview(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, kind             string
		flags                  []string
		limit, requested, want int
	}{

		{"default", "", nil, 0, 20, 2},
		{"config", "running-config", []string{"--parallel=1"}, 0, 1, 1},
		{"host ceiling", "running-config", []string{"--parallel=500"}, 1, 500, 1},
		{"zero", "", []string{"--parallel=0"}, 1, 0, 0},
		{"negative", "", []string{"--parallel=-1"}, 1, 0, 0},
		{"invalid upper bound", "", []string{"--parallel=501"}, 1, 0, 0},
		{"conflict", "running-config", []string{"--dimension=configuration"}, 0, 0, 0},

		{"runtime dependency", "runtime", nil, 0, 20, 2},
		{"whole profile", "both", nil, 0, 20, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := filepath.Join(t.TempDir(), "gatework")
			profile := filepath.Join(root, "environments", "lab")
			dir := filepath.Join(profile, "config")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			for name, content := range map[string]string{
				filepath.Join(root, "gatework.yml"):   "layout_version: 4\ncollect: {parallel: 50}\n",
				filepath.Join(dir, "environment.yml"): "inventory: inventory.yml\ncollect: {max_parallel: 50, modules: {fabric: {parallel: 20}}}\n",
				filepath.Join(dir, "inventory.yml"):   "devices:\n  - {id: leaf1, name: leaf1, mgmt: 192.0.2.1, platform: cisco_nxos}\n  - {id: leaf2, name: leaf2, mgmt: 192.0.2.2, platform: cisco_nxos}\n",
				filepath.Join(dir, "fabric.yml"):      "{}\n",
			} {
				if err := os.WriteFile(name, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx := operator.WithParallelLimit(t.Context(), tc.limit)
			environ := map[string]string{"GATEWORK_HOME": root, "GATEWORK_ENVIRONMENT": "lab"}
			args := []string{"collect", "--dry-run", "--json", "--all"}
			if tc.kind != "" {
				args = append(args, "--kind", tc.kind)
			}
			args = append(args, tc.flags...)
			var out, diag bytes.Buffer

			e := testEnv(&out, &diag)
			e.environ = environ
			code := run(ctx, args, e)
			for _, name := range []string{"data", "run/admission"} {
				if _, err := os.Stat(filepath.Join(profile, name)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("preview created %s: %v", name, err)
				}
			}
			if tc.want == 0 {
				if code == 0 || !json.Valid(out.Bytes()) {
					t.Fatalf("invalid arguments accepted or JSON missing: %d %s %s", code, &out, &diag)
				}
				return
			}
			type limits struct {
				Requested, Effective int
				ModuleParallel       int    `json:"module_parallel"`
				JobID                string `json:"job_id"`
			}
			var doc struct {
				Result struct {
					Concurrency limits
					Plan        struct {
						Parallel                                     int
						Dimensions, Required, Optional, Dependencies []string
						Concurrency                                  limits
					}
				}
			}
			if code != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Result.Concurrency != (limits{Requested: tc.requested, Effective: tc.want, ModuleParallel: 20}) {
				t.Fatalf("preview mismatch: %d %s %s", code, &out, &diag)
			}

			plan := doc.Result.Plan
			if plan.Parallel != tc.want || plan.Concurrency != doc.Result.Concurrency || len(plan.Required) == 0 || plan.Required[0] != "configuration" || len(plan.Dimensions) == 0 || plan.Dimensions[0] != "configuration" {
				t.Fatalf("invalid plan %+v", plan)
			}
			if tc.kind == "runtime" && (len(plan.Dependencies) != 1 || plan.Dependencies[0] != "configuration") {
				t.Errorf("missing runtime dependency: %+v", plan)
			}
			if tc.kind == "running-config" && (len(plan.Dimensions) != 1 || len(plan.Optional) != 0) || tc.kind == "runtime" && (len(plan.Dimensions) < 2 || len(plan.Optional) != 0) {
				t.Error("unexpected scope", plan)
			}

		})
	}
}
