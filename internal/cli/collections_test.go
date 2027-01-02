package cli

import (
	"bytes"
	"encoding/json/v2"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
)

func TestCollectionVisibilityBeforePaging(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	root := t.TempDir()
	e.environ = map[string]string{"GATEWORK_DATA_HOME": root, "GATEWORK_CONFIG_HOME": t.TempDir()}
	for n, id := range []string{"old", "elsewhere", "latest", "hidden"} {
		d := device.Device{ID: id, Mgmt: netip.MustParseAddr("192.0.2.15"), Platform: nxos.Platform, Site: "dc1"}
		if id == "elsewhere" {
			d.Site = "dc2"
		}
		at := time.Now().Add(time.Duration(n-5) * time.Minute)
		m := environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable}}
		b := environment.Collection{Module: "fabric", ID: id, Started: at, Finished: at, Devices: []environment.Member{m}}
		if err := environment.Publish(t.Context(), bootstrap.VersionedDir(root), "lab", b); err != nil {
			t.Fatal(err)
		}
	}
	ctx := (op.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool { return module == "fabric" && d.ID != "hidden" })
	for _, before := range []string{"", "latest", "hidden", "elsewhere"} {
		out.Reset()
		diag.Reset()
		args := []string{"evidence", "collections", "--environment", "lab", "--region", "dc1", "--limit", "1", "--json"}
		if before != "" {
			args = append(args, "--before", before)
		}
		code := run(ctx, args, e)
		if before == "hidden" || before == "elsewhere" {
			if code == 0 || !strings.Contains(out.String(), "collection_unavailable") {
				t.Fatal(code, out.String(), diag.String())
			}
			continue
		}
		var doc struct {
			Result collectionPage `json:"result"`
		}
		if code != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Result.Collections) != 1 {
			t.Fatal(code, out.String(), diag.String())
		}
		want, next := "latest", "latest"
		if before != "" {
			want, next = "old", ""
		}
		if doc.Result.Collections[0].ID != want || doc.Result.Next != next {
			t.Fatal(doc.Result)
		}
	}
}

func TestPatrolCompactPage(t *testing.T) {
	t.Parallel()
	c, _, err := OperatorCommands().Find([]string{"patrol"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ParseFlags([]string{"--cursor", "previous", "--limit", "2", "--fabric", "dc1"}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	page := patrol.Page{Environment: "lab", NextCursor: "next", Items: []patrol.Item{{Subject: "hidden", Summary: "NVE", Status: "fail"}, {Subject: "hidden", Summary: "BGP", Status: "fail"}}}
	if err := (patrolPrinter{&out, c, map[string]string{"hidden": "leaf"}}).WriteOutcome(map[string]any{"result": page}); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.Count(s, "leaf") != 1 || strings.Contains(s, "hidden") || strings.Contains(s, "previous") || !strings.Contains(s, "--cursor next") || strings.Count(s, "--fabric dc1") != 2 {
		t.Fatal(s)
	}
}
