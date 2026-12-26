package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xuri/excelize/v2"

	"github.com/gatework/fabric/internal/provision"
)

func TestAssignmentWorkbookAndYAMLRoundTrip(t *testing.T) {
	t.Parallel()
	l := provision.AccessLink{ID: "wired", Server: "vm-10", Plane: "业务=100;管理=101", Kind: "vpc", Mode: "trunk", VLANs: "100-101",
		STP: "edge", MemberSTP: "edge trunk", MTU: 9000, NativeVLAN: 101, ChannelMode: "active", Description: "server link", Members: []provision.AccessMember{
			{Switch: "leaf-a", Port: "auto", NIC: "eth0"}, {Switch: "leaf-b", Port: "Eth1/10", NIC: "eth1", ExpectedMAC: "0011.2233.4455", Description: "server right"}}}
	sheet := provision.AssignmentSheet{Links: []provision.AccessLink{l,
		{ID: "wired", Server: "bmc-01", Kind: "port", Mode: "access", VLANs: "200", Issues: []string{"unsupported speed"}, Members: []provision.AccessMember{{Switch: "OOB", Port: "auto"}}}}}
	for _, ext := range []string{"yaml", "xlsx"} {
		path := filepath.Join(t.TempDir(), "servers."+ext)
		data, err := encodeAssignmentFile(path, sheet)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readAssignmentFile(path)
		if err != nil {
			t.Fatal(err)
		}
		compare, _ := json.Marshal(got)
		want, _ := json.Marshal(sheet)
		if !bytes.Equal(compare, want) {
			t.Fatalf("%s: %s != %s", ext, compare, want)
		}
		if ext == "xlsx" && got.Links[0].Members[1].Source != "成员 第 3 行" {
			t.Fatal("missing member row")
		}
	}
}

func TestAssignmentWorkbookReportsOriginatingCell(t *testing.T) {
	t.Parallel()
	raw, err := encodeAssignmentBook(provision.AssignmentSheet{Links: []provision.AccessLink{{ID: "one"}}})
	if err != nil {
		t.Fatal(err)
	}
	book, err := excelize.OpenReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer book.Close()
	if err := book.SetCellFormula(linksTab, "F2", "100+1"); err != nil {
		t.Fatal(err)
	}
	data, err := book.WriteToBuffer()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAssignmentBook(data.Bytes()); err == nil || !strings.Contains(err.Error(), "接入 F2") {
		t.Fatalf("formula error = %v", err)
	}
}

func TestTemplateUsesPinnedBackup(t *testing.T) {
	t.Parallel()
	target := filepath.Join(t.TempDir(), "servers.xlsx")
	for _, extra := range [][]string{{"--style", "unknown"}, {"--reference", "switch:Po1"}, {"-o", target}} {
		args := append([]string{"template", "--no-settings", "<capture>", snapshotDir(t), "--list"}, extra...)
		if code, _, msg := runCLI(t, args...); code != ExitError || !strings.Contains(msg, "--list") {
			t.Errorf("%v: %d %s", extra, code, msg)
		}
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("unexpected output: %v", err)
	}
	out := runOK(t, "template", "<capture>", snapshotDir(t), "--intent", testIntent, "--reference", "DC1-LEF01:Eth1/2", "--output", target, "--json")
	var file struct {
		Result struct {
			Path  string
			Bytes int
		}
	}
	if err := json.Unmarshal([]byte(out), &file); err != nil || file.Result.Path != target || file.Result.Bytes == 0 {
		t.Fatalf("template receipt %s", out)
	}
	sheet, err := readAssignmentFile(target)
	if err != nil || len(sheet.Links) != 1 || sheet.Links[0].VLANs != "200" || sheet.Links[0].Mode != "access" {
		t.Fatalf("template from pinned capture: %+v, %v", sheet, err)
	}
}

func TestAssignmentYAMLRejectsUnknownAndCircularData(t *testing.T) {
	t.Parallel()
	for _, data := range []string{"links: []\n---\nlinks: []\n", "links: [{unknowntag: true}]", "links: &cycle [*cycle]"} {
		if _, err := decodeAssignmentYAML([]byte(data)); err == nil {
			t.Fatalf("accepted %q", data)
		}
	}
}

// Both input formats must produce a sheet the common YAML writer can replay.
func FuzzAssignmentInput(f *testing.F) {
	sheet := provision.AssignmentSheet{Links: []provision.AccessLink{{ID: "bmc", Kind: "port", Mode: "access", VLANs: "100", Members: []provision.AccessMember{{Switch: "OOB01", Port: "auto"}}}}}
	for _, book := range []bool{false, true} {
		encode := encodeAssignmentYAML
		if book {
			encode = encodeAssignmentBook
		}
		raw, err := encode(sheet)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(book, raw)
	}
	f.Fuzz(func(t *testing.T, book bool, raw []byte) {
		decode := decodeAssignmentYAML
		if book {
			decode = decodeAssignmentBook
		}
		got, err := decode(raw)
		if err != nil {
			return
		}
		text, err := encodeAssignmentYAML(got)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = decodeAssignmentYAML(text); err != nil {
			t.Fatalf("accepted sheet cannot be replayed: %v", err)
		}
	})
}
