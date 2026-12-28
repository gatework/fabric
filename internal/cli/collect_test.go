package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/fabric/adapter/snapshot"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
)

// Interrupt the third of four serial devices after one success and one failure.
// Late worker cleanup must leave the progress counts and JSON report usable.
func TestCollectBatchInterrupted(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	cmd := &cobra.Command{Use: "collect"}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd.SetContext(ctx)
	cmd.SetOut(&out)
	cmd.Flags().Bool("json", true, "")
	targets := make([]device.Device, 4)
	for i := range targets {
		host := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		targets[i] = device.Device{ID: host.String(), Mgmt: host, Platform: "cisco_nxos"}
	}
	calls := 0
	vrf := nxos.RawCaptures()
	err := collectBatch(cmd, e, targets, t.TempDir(), 1, func(_ context.Context, d device.Device) (inventory.Observation, error) {
		calls++
		switch calls {
		case 1:
			return inventory.Observation{Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
				{Command: vrf[0], Raw: "BGP summary information for VRF VXLAN", RecordedAt: time.Now()},
				{Command: vrf[1], Failure: failure.CodeRejected, Raw: "Invalid command", RecordedAt: time.Now()},
			}}}, nil
		case 2:
			return inventory.Observation{}, failure.New(failure.CodeUnreachable, "unreachable")
		default:
			cancel()
			return inventory.Observation{Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
				{Command: nxos.RunningConfig, Raw: "hostname leaf3", RecordedAt: time.Now()},
				{Command: vrf[0], Failure: failure.CodeCancelled, RecordedAt: time.Now()},
			}}}, context.Canceled
		}
	})
	if !errors.Is(err, context.Canceled) || calls != 3 || !strings.Contains(diag.String(), "已成功 1 台，未成功完成 3 台（执行中 1，未开始 1，此前失败 1）") {
		t.Fatalf("calls=%d, err=%v, stdout=%q stderr=%q", calls, err, out.String(), diag.String())
	}
	var report struct {
		Result struct {
			Devices []inventory.CollectResult
			Path    string
		}
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(report.Result.Path, "collection.json"))
	if err != nil {
		t.Fatal(err)
	}
	interrupted, err := snapshot.ReadCapture(t.Context(), filepath.Join(report.Result.Path, targets[2].Mgmt.String()), nil)
	if err != nil || len(interrupted.Outputs) != 2 || interrupted.Outputs[0].Raw != "hostname leaf3" || interrupted.Outputs[1].Failure != failure.CodeCancelled {
		t.Fatalf("lost interrupted capture: %d outputs, error %v", len(interrupted.Outputs), err)
	}
	var saved struct{ Devices []inventory.CollectResult }
	if err := json.Unmarshal(data, &saved); err != nil || !reflect.DeepEqual(saved.Devices, report.Result.Devices) {
		t.Fatalf("interrupted batch summary lost target outcomes: %v", err)
	}
	for _, row := range report.Result.Devices {
		if row.Error == "" && row.Succeeded == 1 && row.Rejected == 1 && len(row.Failures) == 1 && row.Failures[0] == (inventory.CommandFailure{Command: vrf[1], Code: failure.CodeRejected}) {
			return
		}
	}
	t.Fatalf("missing optional VRF receipt in interrupted report: %+v", report)
}

func TestCollectSnapshotDirectoryOnOwnLine(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	cmd := &cobra.Command{Use: "collect"}
	path := t.TempDir()
	if err := reportCollection(cmd, e, path, []inventory.CollectResult{{Succeeded: 1}}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out.String(), "\n快照目录 "+path+"\n") {
		t.Fatalf("snapshot directory should follow the summary on its own line: %q", out.String())
	}
}
