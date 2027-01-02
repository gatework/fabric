package app

import (
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
)

// ReadPatrol gives CLI users local identity without initializing a key on disk.
// MCP must supply its own scoped identity and field grants.
func ReadPatrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	return ReadPatrolWithNames(ctx, q, nil)
}

// ReadPatrolWithNames populates approved display names for a single text
// rendering. Machine reports retain their original subject and summary.
func ReadPatrolWithNames(ctx context.Context, q patrol.Query, names map[string]string) (patrol.Report, error) {
	ephemeral := false
	if !q.Assistant {
		file := q.Layout.Environ["GATEWORK_IDENTITY_KEY_FILE"]
		explicit := file != ""
		if !explicit {
			file = q.Path + ".identity-key"
		}
		fields := map[string]bool{"hostname": true}
		caller, err := LocalCaller(q.Environment, file, fields)
		if !explicit && err != nil {
			if _, e := os.Lstat(file); errors.Is(e, fs.ErrNotExist) {
				ephemeral = true
				key := make([]byte, 32)
				rand.Read(key)
				caller, err = op.ScopeCaller(op.Caller{Actor: "local", Environment: q.Environment, PolicyDigest: "fabric.cli.patrol", Fields: fields}, key)
			}
		}
		if err != nil {
			return patrol.Report{}, err
		}
		ctx = op.WithCaller(ctx, caller)
	}
	return readPatrol(ctx, q, ephemeral, names)
}
