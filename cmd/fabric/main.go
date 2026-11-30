// Command fabric manages multi-region Cisco Nexus VXLAN EVPN fabrics.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	nterm "github.com/gatework/netops/term"

	"github.com/gatework/fabric/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := nterm.RunQuiet(ctx, os.Stdin, os.Stderr, run)
	stop()
	os.Exit(code)
}

func run(ctx context.Context) int {
	return cli.Run(ctx, os.Args[1:])
}
