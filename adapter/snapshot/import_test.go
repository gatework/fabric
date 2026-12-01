package snapshot_test

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/fabric/adapter/snapshot"
)

func TestImportManifestSelectsFileAndAddress(t *testing.T) {
	t.Parallel()
	src, dst := t.TempDir(), t.TempDir()
	const cmd = "show running-config"
	const raw = "hostname lab\r\n"
	for name, body := range map[string]string{
		"plan.json":      `{"selected":[{"host":"192.0.2.1","backup_filename":"arbitrary.dump"},{"host":"192.0.2.3","backup_filename":"missing"}]}`,
		"arbitrary.dump": raw, "unselected-192.0.2.2.txt": raw,
	} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	matches := func(b []byte) bool { return bytes.Contains(b, []byte("hostname")) }
	path, err := snapshot.ImportBackups(t.Context(), src, dst, cmd, matches)
	if err != nil {
		t.Fatal(err)
	}
	captures, err := snapshot.ReadAll(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if len(captures) != 1 || captures[0].Mgmt.String() != "192.0.2.1" {
		t.Fatalf("unexpected captures: %+v", captures)
	}
	saved, err := os.ReadFile(filepath.Join(path, "192.0.2.1", "01-show-running-config.output"))
	if err != nil || string(saved) != raw {
		t.Fatalf("receipt %q, err %v", saved, err)
	}
	if err := os.WriteFile(filepath.Join(src, "plan.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshot.ImportBackups(t.Context(), src, dst, cmd, matches); err == nil {
		t.Fatal("invalid manifest accepted")
	}
	dirs, err := os.ReadDir(dst)
	if err != nil || len(dirs) != 3 {
		t.Fatalf("failed import left artifacts: %v, err %v", dirs, err)
	}
}

func TestImportPreservesCollectorTimeAndFailureCode(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ds := []device.Device{
		{Mgmt: netip.MustParseAddr("192.0.2.1"), Name: "leaf-1", Vendor: "cisco", Platform: "cisco_nxos", Site: "dc1", Role: "leaf", Model: "N9K", Labels: map[string]string{"rack": "r1"}},
		{Mgmt: netip.MustParseAddr("192.0.2.2"), Name: "leaf-2", Vendor: "cisco_nxos"},
	}
	at := time.Date(2025, 9, 8, 7, 6, 5, 0, time.UTC)
	if err := backup.Begin(ctx, st, ds); err != nil {
		t.Fatal(err)
	}
	r, err := backup.Save(ctx, st, ds[0], []byte("hostname leaf-1\n"), at, cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Finish(ctx, st, []backup.FileReceipt{r, {Selection: backup.Target(ds[1]), Status: "failed", Code: "timeout", Finished: at}}); err != nil {
		t.Fatal(err)
	}
	root, err := snapshot.ImportBackups(ctx, st.Root(), t.TempDir(), "show running-config", func([]byte) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	raw, err := snapshot.Raw(ctx, filepath.Join(root, ds[0].Mgmt.String()))
	if err != nil || !raw.RecordedAt().Equal(at) {
		t.Fatalf("time %s, error %v", raw.RecordedAt(), err)
	}
	b, err := snapshot.ReadBatch(ctx, root)
	if err != nil || len(b.Devices) != 2 || b.Failed != 1 || b.Devices[1].Error != "timeout" {
		t.Fatalf("manifest %+v, error %v", b, err)
	}
	d := b.Devices[0].Device
	if d.Vendor != "cisco" || d.Platform != "cisco_nxos" || d.Model != "N9K" || d.Site != "dc1" || d.Role != "leaf" || d.Labels["rack"] != "r1" {
		t.Fatalf("import lost inventory attributes: %+v", d)
	}
}

func TestImportCommandArchiveKeepsObservationTimeAndRejectedEvidence(t *testing.T) {
	ctx := t.Context()
	src, dst := t.TempDir(), t.TempDir()
	addr := netip.MustParseAddr("192.0.2.10")
	at := time.Date(2025, 9, 8, 7, 6, 5, 0, time.UTC)
	const cmd = "show running-config"
	c := capture.Capture{Host: addr, Outputs: []capture.Output{
		{Command: cmd, Raw: "version 10.3(1) BIOS:version 01\nhostname leaf\n", RecordedAt: at, Duration: time.Second},
		{Command: "show cdp neighbors detail", Raw: "partial text", Failure: failure.CodeRejected, RecordedAt: at},
	}}
	if err := snapshot.Write(ctx, src, c); err != nil {
		t.Fatal(err)
	}
	other := capture.Capture{Host: netip.MustParseAddr("192.0.2.11"), Outputs: []capture.Output{{Command: cmd, Raw: "sysname other\n", RecordedAt: at}}}
	if err := snapshot.Write(ctx, src, other); err != nil {
		t.Fatal(err)
	}
	root, err := snapshot.Import(ctx, src, dst, cmd, nxos.IsBackupConfig)
	if err != nil {
		t.Fatal(err)
	}
	b, err := snapshot.ReadBatch(ctx, root)
	if err != nil || len(b.Devices) != 1 || b.Devices[0].Mgmt != addr.String() || b.Failed != 1 || b.Devices[0].Failure != failure.CodeRejected {
		t.Fatalf("manifest %+v, error %v", b, err)
	}
	raw, err := snapshot.Raw(ctx, filepath.Join(root, addr.String()))
	if err != nil {
		t.Fatal(err)
	}
	cfg, ok := raw.Answer(cmd)
	if !ok || cfg.Raw != c.Outputs[0].Raw || !cfg.RecordedAt.Equal(at) || cfg.Duration != time.Second ||
		len(raw.Failures()) != 1 || raw.Failures()[0].Failure != failure.CodeRejected || raw.Failures()[0].Raw != "partial text" {
		t.Fatalf("roundtrip %+v", raw)
	}
}

func TestImportFailedTargetsRemainInspectableWithoutAdvancingLatest(t *testing.T) {
	ctx := t.Context()
	src, dst := t.TempDir(), t.TempDir()
	plan := []byte(`{"selected":[{"host":"192.0.2.9","vendor":"cisco_nxos","backup_filename":"absent"}]}`)
	if err := os.WriteFile(filepath.Join(src, "plan.json"), plan, 0600); err != nil {
		t.Fatal(err)
	}
	path, err := snapshot.Import(ctx, src, dst, "show running-config", nxos.IsBackupConfig)
	if err != nil {
		t.Fatal(err)
	}
	b, err := snapshot.ReadBatch(ctx, path)
	if err != nil || b.Failed != 1 || len(b.Devices) != 1 || b.Devices[0].Source != cache.SourceUnavailable {
		t.Fatalf("batch %+v, err %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "latest")); !os.IsNotExist(err) {
		t.Fatalf("failed import published %v", err)
	}
}
