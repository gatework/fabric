package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
)

func TestExportReplacesOnlyCompletedRegularFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	dest := filepath.Join(dir, "plan.txt")
	link := filepath.Join(dir, "previous-file")
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	if err := writeOutput(cmd, dest, []byte("first")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dest)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("initial mode %v %v", info, err)
	}
	if err := os.Chmod(dest, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(dest, link); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cmd.SetContext(ctx)
	if err := writeOutput(cmd, dest, []byte("cancelled")); err == nil {
		t.Fatal("cancelled export succeeded")
	}
	same, err := os.Stat(dest)
	if err != nil || !os.SameFile(info, same) || same.Mode().Perm() != 0640 {
		t.Fatal("interrupted export replaced the original")
	}
	cmd.SetContext(t.Context())
	if err := writeOutput(cmd, dest, []byte("second")); err != nil {
		t.Fatal(err)
	}
	// disk.WriteFile stages a private replacement even if the previous
	// export was explicitly shared. Its other hard links must stay intact.
	next, err := os.Stat(dest)
	if err != nil || os.SameFile(info, next) || next.Mode().Perm() != 0600 {
		t.Fatalf("replacement mode/inode: %v, %v", next, err)
	}
	old, err := os.Stat(link)
	if err != nil || !os.SameFile(info, old) || old.Mode().Perm() != 0640 {
		t.Fatalf("changed old hard link: %v, %v", old, err)
	}
	sym := filepath.Join(dir, "symlink")
	if err := os.Symlink(dest, sym); err != nil {
		t.Fatal(err)
	}
	if err := writeOutput(cmd, sym, []byte("bad")); err == nil {
		t.Fatal("symbolic link accepted")
	}
	for path, want := range map[string]string{link: "first", dest: "second"} {
		b, err := os.ReadFile(path)
		if err != nil || string(b) != want {
			t.Fatalf("got %q from %s, err %v", b, path, err)
		}
	}
}
