// Package command provides the shared process entry point for fabric.
package command

import (
	"context"
	"os"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/fabric/internal/cli"
)

// Main runs one fabric invocation.
func Main(args []string) int {
	if catalogRequest(args) {
		return runCatalog(term.WithRequest(context.Background()), args, os.Stdout, os.Stderr)
	}
	return ncli.RunAppProcessArgs("fabric", args, Commands, nil, func(ctx context.Context) int {
		return run(ctx, args)
	})
}

func run(ctx context.Context, args []string) int {
	return cli.Run(ctx, args)
}

// Commands exposes a fresh tree for offline discovery without starting the application.
func Commands() *cobra.Command {
	root := cli.OperatorCommands()
	return root
}
