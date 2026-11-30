// Command fabric manages multi-region Cisco Nexus VXLAN EVPN fabrics.
package main

import (
	"context"
	"os"

	ncli "github.com/gatework/netops/cli"

	"github.com/gatework/fabric/internal/cli"
)

func main() {
	os.Exit(ncli.RunProcess(run))
}

func run(ctx context.Context) int {
	return cli.Run(ctx, os.Args[1:])
}
