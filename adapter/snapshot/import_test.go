package snapshot_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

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
	at := time.Date(2025, 9, 8, 7, 6, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(src, "arbitrary.dump"), at, at); err != nil {
		t.Fatal(err)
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
	if got := captures[0].Outputs[cmd].RecordedAt; !got.Equal(at) {
		t.Fatalf("observation time = %v, want %v", got, at)
	}
	saved, err := os.ReadFile(filepath.Join(path, "192.0.2.1", snapshot.FileName(1, cmd)+".output"))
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
	if err != nil || len(dirs) != 1 {
		t.Fatalf("failed import left artifacts: %v, err %v", dirs, err)
	}
}
