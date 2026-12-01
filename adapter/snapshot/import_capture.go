package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"

	"github.com/gatework/fabric/vendors/nxos"
)

// Import accepts either a configuration backup index or a directory of raw
// switch captures. A backup producer's manifest always controls its selection.
func Import(ctx context.Context, src, root, configCommand string, matches func([]byte) bool) (string, error) {
	path, err := filepath.EvalSymlinks(src)
	if err != nil {
		return "", fmt.Errorf("snapshot: open source: %w", err)
	}
	for _, manifest := range []string{"plan.json", "report.json", "summary.json"} {
		if _, err := os.Lstat(filepath.Join(path, manifest)); err == nil {
			return ImportBackups(ctx, path, root, configCommand, matches)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("snapshot: inspect source: %w", err)
		}
	}
	dirs, err := List(path)
	if err != nil {
		return "", err
	}
	old, err := ReadBatch(ctx, path)
	if err != nil {
		return "", err
	}
	if len(dirs) == 0 && old.Devices == nil {
		return ImportBackups(ctx, path, root, configCommand, matches)
	}
	records := old.Devices
	if records == nil {
		records = make([]DeviceReceipt, 0, len(dirs))
		for _, dir := range dirs {
			records = append(records, DeviceReceipt{Mgmt: filepath.Base(dir), Receipt: cache.Receipt{Stored: true}})
		}
	}
	return importBatch(ctx, root, func(out string, b *Batch) error {
		for _, record := range records {
			addr, err := netip.ParseAddr(record.Mgmt)
			if err != nil {
				return fmt.Errorf("snapshot: invalid device %q", record.Mgmt)
			}
			r, err := importCapture(ctx, path, out, addr, record, old.Devices == nil)
			if err != nil {
				return err
			}
			if r.Mgmt == "" {
				continue
			}
			b.Devices = append(b.Devices, r)
			if r.Error != "" {
				b.Failed++
			}
		}
		return nil
	})
}

func importCapture(ctx context.Context, src, out string, addr netip.Addr, record DeviceReceipt, identify bool) (DeviceReceipt, error) {
	if err := ctx.Err(); err != nil {
		return DeviceReceipt{}, fmt.Errorf("snapshot: import: %w", err)
	}
	d := record.Device
	if !d.Mgmt.IsValid() {
		d = device.Device{ID: addr.String(), Mgmt: addr, Platform: nxos.Platform}
	}
	if d.Mgmt != addr {
		return DeviceReceipt{}, errors.New("snapshot: receipt identity mismatch")
	}
	var c capture.Capture
	var readErr error
	if record.Stored {
		c, readErr = Raw(ctx, filepath.Join(src, addr.String()))
		if readErr != nil {
			readErr = failure.Wrap(failure.CodeInvalid, "verify snapshot", readErr)
		}
	}
	if identify && readErr == nil && !nxos.RecognizesCapture(c) {
		return DeviceReceipt{}, nil
	}
	if readErr == nil && record.Error != "" {
		readErr = unavailable(record.Error)
	}
	r, err := StoreCapture(ctx, out, d, c, cache.SourceStored, readErr)
	if err != nil && r.Failure == failure.CodeStorage {
		return DeviceReceipt{}, err
	}
	return r, nil
}
