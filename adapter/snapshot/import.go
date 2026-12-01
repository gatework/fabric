package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/backup"
	shared "github.com/gatework/netops/store/snapshot"
)

// ImportBackups imports the verified configuration bytes with their original
// observation time. The immutable batch becomes latest only after verification.
func ImportBackups(ctx context.Context, src, root, command string, matches func([]byte) bool) (string, error) {
	index, err := backup.Open(ctx, src)
	if err != nil {
		return "", fmt.Errorf("snapshot: open backups: %w", err)
	}
	counts := index.Counts()
	if counts.Conflicts > 0 {
		return "", fmt.Errorf("snapshot: %d conflicting backup records", counts.Conflicts)
	}
	return importBatch(ctx, root, func(out string, manifest *Batch) error {
		for _, record := range index.Records() {
			if !record.Host.IsValid() {
				return errors.New("备份清单含无效管理地址")
			}
			d := record.Device()
			raw, selected, readErr := readBackup(ctx, index, record)
			if !selected {
				if readErr != nil {
					return readErr
				}
				continue
			}
			probes := ops.ProbeTable{"configuration": command}
			dims := []evidence.Dimension{"configuration"}
			if readErr != nil {
				rec := ops.Receipt(d, probes, dims, capture.Capture{}, cache.SourceUnavailable, readErr)
				manifest.Devices = append(manifest.Devices, DeviceReceipt{Mgmt: d.Mgmt.String(), Error: string(rec.Failure), Receipt: rec})
				manifest.Failed++
				continue
			}
			if !matches([]byte(raw)) {
				continue
			}
			c := capture.Capture{Host: record.Host, Outputs: []capture.Output{{Command: command, Raw: raw, RecordedAt: record.CapturedAt}}}
			if err := shared.WriteDir(ctx, filepath.Join(out, record.Host.String()), c); err != nil {
				return err
			}
			rec := ops.Receipt(d, probes, dims, c, cache.SourceStored, nil)
			rec.Stored = true
			manifest.Devices = append(manifest.Devices, DeviceReceipt{Mgmt: d.Mgmt.String(), Commands: 1, Receipt: rec})
		}
		return nil
	})
}

func importBatch(ctx context.Context, root string, write func(out string, manifest *Batch) error) (string, error) {
	b, err := store.NewCollectionBatch(root, time.Now())
	if err != nil {
		return "", err
	}
	manifest := Batch{Path: b.Root(), StartedAt: time.Now().UTC()}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(b.Root())
		}
	}()
	if err := write(b.Root(), &manifest); err != nil {
		return "", err
	}
	if len(manifest.Devices) == 0 {
		return "", errors.New("没有可导入的 NX-OS 运行配置或回显")
	}
	manifest.FinishedAt = time.Now().UTC()
	if _, err = b.WriteJSON(ctx, "collection.json", manifest); err != nil {
		return "", err
	}
	// Publication can fail after changing latest (for example on directory sync).
	// Keep the completed batch available in either case.
	published = true
	if slices.ContainsFunc(manifest.Devices, func(r DeviceReceipt) bool { return r.Stored && r.Commands > 0 }) {
		if _, err = b.Publish(ctx); err != nil {
			return "", err
		}
	}
	return b.Root(), nil
}

func readBackup(ctx context.Context, index *backup.Directory, record backup.Record) (string, bool, error) {
	var readErr error
	var raw string
	if record.Status != backup.StatusAvailable {
		switch strings.ToLower(record.Vendor) {
		case "", "cisco", "nxos", "cisco_nxos", "cisco_nexus":
		default:
			return "", false, nil
		}
		readErr = unavailable(record.Reason)
	} else {
		var found bool
		raw, _, found, readErr = index.Read(ctx, record.Host, shared.MaxOutput)
		if ctx.Err() != nil {
			return "", false, fmt.Errorf("snapshot: import: %w", ctx.Err())
		}
		if readErr != nil || !found {
			readErr = failure.New(failure.CodeInvalid, "verify backup")
		}
	}

	return raw, true, readErr
}

func unavailable(reason string) error {
	code := failure.Code(reason)
	if !code.Valid() {
		code = failure.CodeIncomplete
	}
	return failure.New(code, "backup")
}
