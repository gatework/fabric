package netconnector

import (
	"context"

	"github.com/gatework/netops/v2/change"
)

// PrepareWrites checks the entire approved command list before the first intent.
func (a session) PrepareWrites(ctx context.Context, commands []change.Command) error {
	return a.s.Preflight(ctx, commands, "", false)
}
