package snapshot_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/capture"

	"github.com/gatework/fabric/adapter/snapshot"
)

func TestEncodeReadRoundTrip(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	outputs := map[string]string{
		"show nve peers":      "show nve peers\r\nInterface Peer-IP State\r\nnve1 10.0.0.1 Up\r\nleaf1# ",
		"show running-config": "hostname leaf1\n",
	}
	c := capture.Capture{Host: netip.MustParseAddr("192.0.2.1"), Prompt: "leaf1# "}
	for _, command := range []string{"show running-config", "show nve peers"} {
		c.Outputs = append(c.Outputs, capture.Output{Command: command, Raw: outputs[command], RecordedAt: time.Unix(0, 0)})
	}
	if err := snapshot.Write(t.Context(), root, c); err != nil {
		t.Fatal(err)
	}
	caps, err := snapshot.ReadAll(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(caps) != 1 || caps[0].Mgmt.String() != "192.0.2.1" {
		t.Fatalf("captures = %+v", caps)
	}
	if got := caps[0].Outputs["show nve peers"].Text; got != "Interface Peer-IP State\nnve1 10.0.0.1 Up" {
		t.Errorf("cleaned output = %q", got)
	}
}

func TestReadRejectsDigestMismatch(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dir := filepath.Join(root, "192.0.2.2")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "01-x.json"), []byte(`{"command":"x","sha256":"00"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "01-x.output"), []byte("y"), 0o600)
	if _, err := snapshot.Read(dir); err == nil {
		t.Fatal("digest mismatch accepted")
	}
}

func TestFailedReceiptCannotSupplyAnAnswer(t *testing.T) {
	dir := t.TempDir()
	for name, meta := range map[string]string{"old": `{"command":"old"}`, "failed": `{"command":"failed","success":false}`} {
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(meta), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".output"), []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := snapshot.Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Outputs["failed"]; ok || c.Outputs["old"].Text != "partial" {
		t.Fatalf("answers: %+v", c.Outputs)
	}
}

func TestClean(t *testing.T) {
	t.Parallel()
	got := snapshot.Clean("show x\r\r\nline\r\n\rSW-1(config)# ", "show x", "")
	if got != "line" {
		t.Errorf("clean = %q", got)
	}
}

func TestReadRejectsDeclaredFailureAndWrongSize(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "192.0.2.77")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "01-config")
	if err := os.WriteFile(path+".output", []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".json", []byte(`{"command":"x","bytes":3,"success":false,"error":"rejected"}`), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := snapshot.Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Outputs["x"]; ok {
		t.Fatal("declared failure was read as a successful configuration")
	}
	if err := os.WriteFile(path+".json", []byte(`{"command":"x","bytes":2,"success":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshot.Read(dir); err == nil {
		t.Fatal("declared length mismatch was accepted")
	}
}
