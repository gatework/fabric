package nxos

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric/device"
)

// KindRestore identifies an atomic rollback to a checkpoint from a recorded execution.
const KindRestore change.Kind = "nxos.checkpoint.restore"

var checkpointName = regexp.MustCompile(`^fabric-[0-9a-f]{12}-[0-9]{8}T[0-9]{6}$`)

// CheckpointRestore binds one atomic rollback to the fingerprint recorded at its source.
type CheckpointRestore struct {
	Source      string          `json:"source_execution"`
	Plan        evidence.Digest `json:"source_plan"`
	Name        string          `json:"checkpoint"`
	Fingerprint evidence.Digest `json:"fingerprint"`
}

// Kind identifies this operation in a portable plan envelope.
func (r CheckpointRestore) Kind() change.Kind { return KindRestore }

// Validate checks the source binding and the native checkpoint token.
func (r CheckpointRestore) Validate() error {
	decoded, err := hex.DecodeString(r.Source)
	if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != r.Source || !r.Plan.Valid() || !r.Fingerprint.Valid() || !checkpointName.MatchString(r.Name) || !strings.HasPrefix(r.Name, "fabric-"+r.Source[:12]+"-") {
		return fmt.Errorf("%w: checkpoint receipt", change.ErrInvalid)
	}
	return nil
}

// Eligible requires a checkpoint bound to an execution.
func (r CheckpointRestore) Eligible(*device.Config) error { return r.Validate() }

// Satisfied compares the observed configuration with the original preimage.
func (r CheckpointRestore) Satisfied(cfg *device.Config) bool {
	return cfg != nil && cfg.Fingerprint == string(r.Fingerprint)
}

// Render records the exact NX-OS operation executed by the checkpoint dialogue.
func (r CheckpointRestore) Render(*device.Config) (change.Script, error) {
	if err := r.Validate(); err != nil {
		return change.Script{}, err
	}
	return change.Script{Commands: change.Commands("rollback running-config checkpoint " + r.Name + " atomic")}, nil
}
