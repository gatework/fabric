package command

import (
	"context"
	"io"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

// Match only output flags before commands. A file or selector named
// "commands" must still be handled by the application.
func catalogRequest(args []string) bool {
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "commands":
			return true
		case arg == "--format" && len(args) > 0:
			args = args[1:]
		case arg == "--json", strings.HasPrefix(arg, "--json="), strings.HasPrefix(arg, "--format="):
		default:
			return false
		}
	}
	return false
}

// Keep discovery isolated from settings, credentials and device preflight.
func runCatalog(ctx context.Context, args []string, out, diag io.Writer) (code int) {
	delivery := ncli.NewDelivery(out, diag)
	defer delivery.Finish(&code)
	root := &cobra.Command{Use: "fabric", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(&cobra.Command{Use: "commands", Short: "列出命令、参数和作用范围", Args: cobra.NoArgs, RunE: showCatalog})
	ncli.Configure(root)
	root.SetArgs(args)
	root.SetOut(delivery.Output)
	root.SetErr(diag)
	cmd, err := ncli.Execute(ctx, root)
	ncli.ConfigureFailure(delivery.Output, cmd, args, err)
	if err != nil {
		_ = term.Printf(diag, "请检查命令参数，使用 fabric commands --help 查看用法\n")
		return ncli.ExitCode(err)
	}
	return 0
}

func showCatalog(c *cobra.Command, _ []string) error {
	source := Commands()
	out := c.OutOrStdout()
	if machine, _ := c.Flags().GetBool("json"); machine {
		if ncli.Discover(c.Context(), source, []string{"commands", "--json"}, out, c.ErrOrStderr()) != 0 {
			return io.ErrShortWrite
		}
		return nil
	}
	for _, group := range source.Groups() {
		var names []string
		for _, cmd := range source.Commands() {
			if cmd.GroupID == group.ID && !cmd.Hidden && cmd.Name() != "help" {
				names = append(names, cmd.Name())
			}
		}
		if len(names) > 0 {
			if err := term.Printf(out, "%-8s  %s\n", group.Title, strings.Join(names, "  ")); err != nil {
				return err
			}
		}
	}
	return term.Printf(out, "命令目录  commands --json\n查看子命令和参数  fabric <命令> --help\n")
}
