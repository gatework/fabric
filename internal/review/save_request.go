package review

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/disk"
)

// SaveKey identifies a single submission. Only digests are persisted.
type SaveKey struct {
	ID            evidence.Digest
	Input         evidence.Digest
	PreviewDigest string `json:"preview_digest,omitempty"`
}

// NewSaveKey binds the caller's key to the environment and the semantic inputs.
// Timestamps assigned during planning are deliberately excluded.
func NewSaveKey(environment, actor, key string, input any) (SaveKey, error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return SaveKey{}, err
	}
	digest := evidence.DigestOf(raw)
	if key == "" {
		key = string(digest)
	}
	id, _ := json.Marshal([3]string{environment, actor, key})
	return SaveKey{ID: evidence.DigestOf(id), Input: digest}, nil
}

type saveRecord struct {
	Key     SaveKey          `json:"key"`
	Receipt ProvisionReceipt `json:"receipt"`
}

// ErrSaveConflict signals reuse of a submission key for changed input.
var ErrSaveConflict = errors.New("workflow: save key already used for another request")

// ErrSavePending signals an incomplete previous publication.
var ErrSavePending = errors.New("workflow: previous save requires reconciliation")

func (k SaveKey) file(intent string) string { return intent + ".save-" + string(k.ID) + ".json" }

func (k SaveKey) persist(ctx context.Context, intent string, r ProvisionReceipt) error {
	record, err := json.Marshal(saveRecord{Key: k, Receipt: r})
	if err != nil {
		return err
	}
	_, err = disk.WriteFile(ctx, k.file(intent), record)
	return err
}

// SavedProvision returns a compact receipt, never a fresh authorization or a plan.
// A prepared record survives a crash between the intent rename and publication.
func SavedProvision(ctx context.Context, intent, plans string, k SaveKey) (ProvisionReceipt, bool, error) {
	var saved saveRecord
	if !k.ID.Valid() || !k.Input.Valid() {
		return ProvisionReceipt{}, false, ErrTampered
	}
	path, err := filepath.EvalSymlinks(intent)
	if err != nil {
		return ProvisionReceipt{}, false, err
	}
	data, _, err := disk.ReadFile(ctx, k.file(path), 16<<10)
	if errors.Is(err, fs.ErrNotExist) {
		return ProvisionReceipt{}, false, nil
	}
	if err != nil {
		return ProvisionReceipt{}, false, err
	}
	if json.Unmarshal(data, &saved) != nil || saved.Key.ID != k.ID || saved.Receipt.RequestID != string(k.ID) {
		return ProvisionReceipt{}, false, ErrTampered
	}
	if saved.Key.Input != k.Input {
		return ProvisionReceipt{}, false, ErrSaveConflict
	}
	r := saved.Receipt
	if r.PreviewDigest != k.PreviewDigest || saved.Key.PreviewDigest != k.PreviewDigest ||
		r.Confirmed != (r.PreviewDigest != "") || r.Confirmed && !evidence.Digest(r.PreviewDigest).Valid() {
		return ProvisionReceipt{}, false, ErrTampered
	}
	if !evidence.Digest(r.Revision).Valid() || !evidence.Digest(r.IntentDigest).Valid() {
		return ProvisionReceipt{}, false, ErrTampered
	}
	if r.PlanID != "" {
		if !evidence.Digest(r.PlanID).Valid() {
			return ProvisionReceipt{}, false, ErrTampered
		}
		r.Path = filepath.Join(plans, r.PlanID)
	}
	if r.Committed && r.Saved {
		return r, true, nil
	}
	_, current, err := disk.ReadFile(ctx, path, 16<<20)
	if err != nil {
		return ProvisionReceipt{}, false, err
	}
	if current == r.IntentDigest && current != r.Revision {
		_, old, err := disk.ReadFile(ctx, path+".bak", 16<<20)
		if err != nil || old != r.Revision {
			return ProvisionReceipt{}, true, ErrIntentChanged
		}
		r.Committed = true
	}
	return r, true, fmt.Errorf("%w: %s", ErrSavePending, r.Phase)
}

// RecordPublication marks the durable publication and index stage. It does not
// rewrite the intent, generate another allocation or reissue device commands.
func RecordPublication(ctx context.Context, intent string, r ProvisionReceipt) (err error) {
	if r.RequestID == "" {
		return nil
	}
	if !evidence.Digest(r.RequestID).Valid() || !r.Committed || !r.Saved {
		return ErrTampered
	}
	path, err := filepath.EvalSymlinks(intent)
	if err != nil {
		return err
	}
	lock, err := disk.Lock(ctx, path+".lock", 5*time.Second)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	record, err := matchingSaveRecord(ctx, path, r)
	if err != nil {
		return err
	}
	r.PreviewDigest, r.Confirmed = record.Receipt.PreviewDigest, record.Receipt.Confirmed
	r.Indexed = r.PlanID != ""
	return record.Key.persist(ctx, path, r)
}

// Caller holds the intent lock. A repair may recover the recorded confirmation
// only after verifying that the request ID and both revisions identify it.
func matchingSaveRecord(ctx context.Context, path string, r ProvisionReceipt) (saveRecord, error) {
	var record saveRecord
	k := SaveKey{ID: evidence.Digest(r.RequestID)}
	if !k.ID.Valid() {
		return record, ErrTampered
	}
	data, _, err := disk.ReadFile(ctx, k.file(path), 16<<10)
	if err != nil {
		return record, err
	}
	if json.Unmarshal(data, &record) != nil || record.Key.ID != k.ID || record.Receipt.PlanID != r.PlanID ||
		record.Receipt.RequestID != r.RequestID || record.Receipt.IntentDigest != r.IntentDigest || record.Receipt.Revision != r.Revision ||
		record.Receipt.PreviewDigest != record.Key.PreviewDigest || record.Receipt.Confirmed != (record.Key.PreviewDigest != "") ||
		record.Receipt.Confirmed && !evidence.Digest(record.Key.PreviewDigest).Valid() {
		return record, ErrTampered
	}
	return record, nil
}
