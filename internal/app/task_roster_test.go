package app

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func TestTaskPipelineValidationAndSelection(t *testing.T) {
	t.Parallel()
	path := taskFleet(t, taskPipelineThreshold+1)
	ctx := testCaller(t, "viewer", true)
	q := InsightRequest{Environment: "lab", Collection: "batch", IP: "10.10.100.31"}
	full, err := ReadInsight(ctx, path, "endpoint.lookup", q)
	if err != nil || len(full.Rows) == 0 || len(full.Evidence) == 0 {
		t.Fatalf("full roster %v %+v", err, full.Gaps)
	}
	updateScanDB(t, path, `UPDATE private_members SET receipt_json=json_set(receipt_json,'$.failure','timeout')
 WHERE json_extract(device_json,'$.id')='leaf-1'`)
	if p, err := ReadInsight(ctx, path, "endpoint.lookup", q); err == nil || len(p.Rows) > 0 {
		t.Fatalf("corrupt member was reused or accepted: %v", err)
	}
	limited := (op.Operation{}).WithDeviceAuthorization(ctx, func(module string, d nd.Device) bool { return module == "fabric" && d.ID != "leaf-1" })
	q.IP = "10.10.100.32"
	if p, err := ReadInsight(limited, path, "endpoint.lookup", q); err != nil || len(p.Rows) == 0 {
		t.Fatalf("excluded member affected authorized results: %v %+v", err, p.Gaps)
	}
}

func TestTaskPipelineEarlyStop(t *testing.T) {
	t.Parallel()
	path := taskFleet(t, 1)
	ctx := t.Context()
	err := environment.Read(ctx, path, func(db *sql.DB) error {
		members, err := loadInventory(ctx, db, "batch", 1)
		if err != nil {
			return err
		}
		batch, err := environment.OpenPinnedBatch(ctx, db, environment.CollectionRef{Environment: "lab", Module: "fabric", ID: "batch"})
		if err != nil {
			return err
		}
		defer batch.Close()
		keys := make([]string, taskPipelineThreshold)
		for i := range keys {
			keys[i] = members[0].key
		}
		for _, err := range taskMembers(ctx, batch, keys) {
			if err != nil {
				return err
			}
			break
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		for _, err := range taskMembers(canceled, batch, keys) {
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled read returned %v", err)
			}
			return nil
		}
		t.Fatal("lost cancellation")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
