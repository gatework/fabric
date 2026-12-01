package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	xterm "golang.org/x/term"

	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/settings"

	"github.com/gatework/netops/term"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	nbootstrap "github.com/gatework/netops/bootstrap"

	"github.com/gatework/fabric/internal/bootstrap"
)

// Exit codes.
const (
	ExitOK         = term.ExitOK
	ExitIncomplete = term.ExitError
	ExitError      = term.ExitUsage
	ExitFindings   = term.ExitFindings
	ExitSignal     = term.ExitInterrupted
)

// exitError carries a specific exit code with an optional message.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func exit(code int, format string, args ...any) error {
	return &exitError{code: code, msg: fmt.Sprintf(format, args...)}
}

// env abstracts process state for tests.
type env struct {
	stdin       io.Reader
	stdout      io.Writer
	stderr      io.Writer
	lookup      func(string) (string, bool)
	credentials func(context.Context) (bootstrap.Credentials, error)
	tty         bool
	// environ and home locate fabric.yml and the data directory; empty in
	// tests, where flags carry everything.
	environ map[string]string
	home    string
}

// Run executes the command line and returns the process exit code.
func Run(ctx context.Context, args []string) int {
	tty := xterm.IsTerminal(int(os.Stdin.Fd()))
	home, _ := os.UserHomeDir()
	return run(ctx, args, env{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, lookup: os.LookupEnv, tty: tty,
		environ: nbootstrap.Environ(os.Environ()), home: home})
}

func run(ctx context.Context, args []string, e env) int {
	stdout := ncli.CheckedWriter(e.stdout)
	e.stdout = stdout
	var path, envFile string
	var disabled bool
	e.credentials = func(ctx context.Context) (bootstrap.Credentials, error) {
		layout := nbootstrap.Env{App: "fabric", Home: e.home, Environ: e.environ}
		effective, err := layout.LoadCredentials(ctx, path, envFile, disabled)
		if err != nil {
			return bootstrap.Credentials{}, err
		}
		return bootstrap.CredentialsFromEnv(effective)
	}
	root := newRoot(e) //nolint:contextcheck // Cobra passes ctx to every command through cmd.Context().
	// Cobra handles --help before pre-run hooks and validates required flags after them.
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		if cmd.Parent() == root && cmd.Name() == "help" {
			return nil
		}
		settings, err := cmd.Flags().GetString("settings")
		if err != nil {
			return err
		}
		disabled, _ = cmd.Flags().GetBool("no-settings")
		envFile, _ = cmd.Flags().GetString("env-file")
		cfg, err := bootstrap.LoadSettings(ctx, e.environ, e.home, settings, disabled)
		if err != nil {
			return err
		}
		path = cfg.Path
		applyDefaults(root, cfg)
		return nil
	}
	ncli.Configure(root)
	root.SetArgs(args)
	root.SetOut(e.stdout)
	root.SetErr(e.stderr)
	err := root.ExecuteContext(ctx)
	if xe, ok := errors.AsType[*exitError](err); ok && xe.code == ExitSignal {
		return ExitSignal
	}
	if ctx.Err() != nil {
		_, _ = fmt.Fprintln(e.stderr, "已中断")
		return ExitSignal
	}
	if stdout.Err() != nil {
		fmt.Fprintln(e.stderr, "写入标准输出失败：", stdout.Err())
		return ExitIncomplete
	}
	if err == nil {
		return ExitOK
	}
	if xe, ok := errors.AsType[*exitError](err); ok {
		if xe.msg != "" {
			_, _ = fmt.Fprintln(e.stderr, xe.msg)
		}
		return xe.code
	}
	_, _ = fmt.Fprintln(e.stderr, "错误："+err.Error())
	return ExitError
}

func newRoot(e env) *cobra.Command {
	root := &cobra.Command{
		Use:           "fabric",
		Short:         "多区域 Cisco Nexus VXLAN EVPN Fabric 控制器",
		Long:          "多区域 Cisco Nexus VXLAN EVPN Fabric 控制器：采集并检查 fabric，按意图与基线规划配置，分批次安全下发。\n\n默认采集目录：~/.local/share/gatework/fabric/latest\n配置文件：~/.gatework/fabric.yml（可选）",
		Example:       "  fabric collect\n  fabric check --collect\n  fabric health --collect",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetGlobalNormalizationFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		switch name {
		case "config":
			name = "settings"
		case "live":
			name = "collect"
		}
		return pflag.NormalizedName(name)
	})
	root.Version = ncli.Version()
	root.Flags().BoolP("version", "v", false, "显示版本")
	root.SetVersionTemplate("fabric {{.Version}}\n")
	root.PersistentFlags().Bool("quiet", false, "隐藏采集进度")
	root.PersistentFlags().Bool("json", false, "输出 JSON")
	root.PersistentFlags().String("settings", "", "工具运行设置 YAML 文件")
	root.PersistentFlags().Bool("no-settings", false, "跳过自动发现的设置与凭据文件")
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.AddCommand(settings.Command(nbootstrap.Env{App: "fabric", Environ: e.environ, Home: e.home}, settings.Schema[bootstrap.Config]))
	root.AddCommand(
		newParse(e), newCollect(e), newCollection(e), newCache(e), newSnapshot(e), newCheck(e), newBaseline(e),
		newAdopt(e), newDeploy(e), newRollback(e),
		newNetwork(e), newTenant(e), newSwitch(e), newPort(e),
		ncli.RetiredCommand("status", "fabric health"), ncli.RetiredCommand("backup", "fabric check --snapshot <备份快照>"),
		ncli.RetiredCommand("plan", "fabric deploy plan"), ncli.RetiredCommand("import", "fabric adopt"),
		newStatus(e), newDiff(e), newLocate(e), newPath(e), newTopology(e), newImpact(e), newCapacity(e), newReport(e),
	)
	root.AddGroup(&cobra.Group{ID: "data", Title: "采集与数据"}, &cobra.Group{ID: "inspect", Title: "查询与检查"}, &cobra.Group{ID: "changes", Title: "规划与变更"})
	for _, child := range root.Commands() {
		switch child.Name() {
		case "collect", "collection", "cache", "snapshot", "parse":
			child.GroupID = "data"
		case "baseline", "adopt", "plan", "deploy", "rollback":
			child.GroupID = "changes"
		case "check", "health", "diff", "locate", "path", "topology", "impact", "capacity", "report", "network", "tenant", "switch", "port":
			child.GroupID = "inspect"
		}
	}
	setDefaultArgs(root)
	return root
}

// Fabric operations select targets with flags unless they declare positional arguments.
func setDefaultArgs(cmd *cobra.Command) {
	if cmd.Runnable() && cmd.Args == nil {
		cmd.Args = cobra.NoArgs
	}
	for _, child := range cmd.Commands() {
		setDefaultArgs(child)
	}
}
