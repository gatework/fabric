package fleet

import (
	"context"
	"errors"

	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

// ErrUnknownCommand means no parser is registered for this show command.
var ErrUnknownCommand = errors.New("unsupported capture command")

// ParseFile reads one bounded capture. A blank command selects running
// configuration. For a show command the switch retains dimension coverage.
func ParseFile(ctx context.Context, file, command string) (*device.Switch, error) {
	dim, ok := nxos.Dimension(command)
	if command != "" && !ok {
		return nil, ErrUnknownCommand
	}
	body, _, err := disk.ReadFile(ctx, file, parse.DefaultMaxBytes)
	if err != nil {
		return nil, err
	}
	text := snapshot.Clean(string(body), command, "")
	sw := &device.Switch{}
	if command == "" {
		sw.Config, err = nxos.ParseConfig(ctx, text)
		if err != nil {
			return nil, err
		}
	} else {
		nxos.Observe(ctx, sw, dim, text)
	}
	return sw, ctx.Err()
}
