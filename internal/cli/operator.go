package cli

import (
	"context"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/bootstrap"
)

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command { return newRoot(env{}) }

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	home, _ := os.UserHomeDir()
	return run(ctx, args, env{stdin: strings.NewReader(""), stdout: out, stderr: errOut, lookup: os.LookupEnv, environ: nboot.Environ(os.Environ()), home: home})
}
