// Command fabric manages multi-region Cisco Nexus VXLAN EVPN fabrics.
package main

import (
	"os"

	"github.com/gatework/fabric/command"
)

func main() {
	os.Exit(command.Main(os.Args[1:]))
}
