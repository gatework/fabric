// Command fabric manages multi-region Cisco Nexus VXLAN EVPN fabrics.
package main

import (
	"context"
	"os"

	ncboot "github.com/gatework/net-connector/bootstrap"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/fabric/internal/cli"
)

func main() {
	os.Exit(ncli.RunAppProcess("fabric", cli.OperatorCommands, nil, run))
}

func run(ctx context.Context) int {
	var limits ncboot.ServiceLimits
	ctx, err := limits.Local(ctx)
	if err != nil {
		return ncli.ExitCode(err)
	}
	return cli.Run(ctx, os.Args[1:])
}
