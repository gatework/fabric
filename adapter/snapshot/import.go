package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/store/backup"
	shared "github.com/gatework/netops/v2/store/snapshot"
)

// ImportBackups publishes one new snapshot containing only configuration receipts.
// It prints no device data and leaves existing snapshots untouched.
func ImportBackups(ctx context.Context, src, root, command string, matches func([]byte) bool) (string, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("snapshot: prepare destination: %w", err)
	}
	stage, err := os.MkdirTemp(root, ".import-")
	if err != nil {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()
	count := 0
	write := func(addr netip.Addr, raw []byte, at time.Time) error {
		if !matches(raw) {
			return nil
		}
		if err := writeConfig(ctx, stage, addr, command, raw, at); err != nil {
			return err
		}
		count++
		return nil
	}
	if err := readBackups(ctx, src, write); err != nil {
		return "", fmt.Errorf("snapshot: import %s: %w", src, err)
	}
	if count == 0 {
		return "", fmt.Errorf("snapshot: no NX-OS configuration backups in %s", src)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	dest := filepath.Join(root, strings.TrimPrefix(filepath.Base(stage), "."))
	if err := os.Rename(stage, dest); err != nil {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	return dest, nil
}

// A plan is authoritative, including when it selects no available devices.
// Without one, retain the broader filename conventions supported by Fabric.
func readBackups(ctx context.Context, src string, write func(netip.Addr, []byte, time.Time) error) error {
	_, err := os.Lstat(filepath.Join(src, "plan.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return readFlatBackups(ctx, src, write)
	}
	if err != nil {
		return fmt.Errorf("inspect plan: %w", err)
	}
	index, err := backup.Open(ctx, src)
	if err != nil {
		return err
	}
	counts := index.Counts()
	if counts.Invalid != 0 || counts.Conflicts != 0 {
		return fmt.Errorf("plan.json: %d invalid entries, %d conflicting addresses", counts.Invalid, counts.Conflicts)
	}
	for _, entry := range index.Entries() {
		raw, at, found, err := index.Read(ctx, entry.Host, maxOutput)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("plan.json: missing configuration for %s", entry.Host)
		}
		if err := write(entry.Host, []byte(raw), at); err != nil {
			return err
		}
	}
	return nil
}

func readFlatBackups(ctx context.Context, src string, write func(netip.Addr, []byte, time.Time) error) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return fmt.Errorf("list backups: %w", err)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
		ext := filepath.Ext(entry.Name())
		switch strings.ToLower(ext) {
		case ".txt", ".cfg", ".conf":
		default:
			continue
		}
		if !entry.Type().IsRegular() {
			continue
		}
		stem := strings.TrimSuffix(entry.Name(), ext)
		addr, err := netip.ParseAddr(stem[strings.LastIndexByte(stem, '-')+1:])
		if err != nil {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
		if info.Size() > maxOutput {
			return fmt.Errorf("snapshot: %s exceeds size limit", entry.Name())
		}
		raw, err := os.ReadFile(filepath.Join(src, entry.Name()))
		if err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
		if err := write(addr, raw, info.ModTime()); err != nil {
			return err
		}
	}
	return nil
}

func writeConfig(ctx context.Context, stage string, addr netip.Addr, command string, raw []byte, at time.Time) error {
	dir := filepath.Join(stage, addr.String())
	// Reserve the address before WriteDir, which would replace an earlier backup.
	if err := os.Mkdir(dir, 0700); err != nil {
		return fmt.Errorf("snapshot: %s: %w", addr, err)
	}
	return shared.WriteDir(ctx, dir, capture.Capture{Host: addr, Outputs: []capture.Output{{Command: command, Raw: string(raw), RecordedAt: at}}})
}
