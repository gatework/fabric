package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/numbering"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/netops/v2/patrol"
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
	code  int
	msg   string
	cause error
}

func (e *exitError) Error() string { return e.msg }

func (e *exitError) Unwrap() error { return e.cause }

func exit(code int, format string, args ...any) error {
	var causes []error
	for _, arg := range args {
		if cause, ok := arg.(error); ok {
			causes = append(causes, cause)
		}
	}
	return &exitError{code: code, msg: fmt.Sprintf(format, args...), cause: errors.Join(causes...)}
}

// incompleteResult preserves the partial result while giving scripts the
// same reason a person sees on the terminal.
func incompleteResult(code, message string) error {
	return term.WithIssue(&exitError{code: ExitIncomplete, msg: message}, term.Issue{Code: code})
}

// env abstracts process state for tests.
type env struct {
	delivery         *ncli.Delivery
	linked           bool
	operatorNetwork  string
	environmentName  string
	collectionID     string
	collectionPlan   collectionPlan
	execution        collectionExecution
	latest           bool
	deliveryFailures []string
	sets             map[string]*snapshot.Set // bound immutable sets for this invocation
	stdin            io.Reader
	stdout           io.Writer
	stderr           io.Writer
	lookup           func(string) (string, bool)
	credentials      func(context.Context) (bootstrap.Credentials, error)

	foregroundCollection bool
	// environ and home locate fabric.yml and the data directory; empty in
	// tests, where flags carry everything.
	environ map[string]string
	home    string
}

// processLimits defers admission only for a standalone, read-only collect.
// Linked calls keep their caller's limits, including when run without a profile.
func processLimits(ctx context.Context, args []string, e *env) (context.Context, error) {
	e.foregroundCollection = !e.linked && e.operatorNetwork == "" && e.environ["GATEWORK_SERVICE_LIMITS"] != "1" &&
		ncli.ProcessOptions(OperatorCommands, args).Command == "collect"
	if e.linked || e.foregroundCollection {
		return ctx, nil
	}
	var limits bootstrap.ServiceLimits
	return limits.Local(ctx)
}

// Run executes the command line and returns the process exit code.
func Run(ctx context.Context, args []string) int {
	home, _ := os.UserHomeDir()
	e := env{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, lookup: os.LookupEnv,
		environ: nbootstrap.Environ(os.Environ()), home: home}
	ctx, err := processLimits(ctx, args, &e)
	if err != nil {
		return ncli.ExitCode(err)
	}
	return run(ctx, args, e)
}

func run(ctx context.Context, args []string, e env) (exitCode int) {
	delivery := ncli.NewDelivery(e.stdout, e.stderr)
	output := delivery.Output
	defer delivery.Finish(&exitCode)
	e.delivery = delivery
	e.stdout = output
	var path, envFile string
	var disabled bool
	e.credentials = func(ctx context.Context) (bootstrap.Credentials, error) {
		layout := nbootstrap.Env{App: "fabric", Home: e.home, Environ: e.environ}
		effective, err := layout.LoadCredentials(ctx, path, envFile, layout.SkipCredentialDiscovery(disabled))
		if err != nil {
			return bootstrap.Credentials{}, err
		}
		return bootstrap.CredentialsFromEnv(effective)
	}
	e.sets = make(map[string]*snapshot.Set)
	root := newRoot(e) //nolint:contextcheck // Cobra passes ctx to every command through cmd.Context().
	// Cobra handles --help before pre-run hooks and validates required flags after them.
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		// The root only displays help. Leave its flags at their declared defaults.
		if cmd == root {
			return nil
		}
		settings, err := cmd.Flags().GetString("settings")
		if err != nil {
			return err
		}
		disabled, _ = cmd.Flags().GetBool("no-settings")
		envFile, _ = cmd.Flags().GetString("env-file")
		network, _ := cmd.Flags().GetString("environment")
		var cfg bootstrap.Config
		if e.operatorNetwork != "" {
			cfg, err = bootstrap.LoadOperatorSettings(ctx, e.environ, e.home, e.operatorNetwork)
		} else {
			cfg, err = bootstrap.LoadSettings(ctx, e.environ, e.home, settings, network, disabled)
		}
		if err != nil {
			return err
		}
		layout := nbootstrap.Env{App: bootstrap.App, Home: e.home, Environ: e.environ}
		path = cfg.Path
		cmd.SetContext(commandContext(ctx, cfg, layout.SkipCredentialDiscovery(disabled)))
		if err := applyDefaults(ctx, cmd, cfg); err != nil {
			return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
		}
		if err := checkStorageFlags(cmd, layout); err != nil {
			return err
		}
		// The pinned impact workflow reads the archived intent. Only the
		// legacy explicitly sourced impact view needs a local intent file.
		if cmd.Name() == "impact" && dailyKey(cmd, e) != "" { //nolint:contextcheck // cmd.Context() includes the resolved settings.
			delete(cmd.Flags().Lookup("intent").Annotations, cobra.BashCompOneRequiredFlag)
		}
		if err := requiredOptions(cmd); err != nil {
			return err
		}
		return resolveSnapshots(ctx, cmd, layout, cfg.Network, e.sets, e.operatorNetwork)

	}

	configureShell(root, e, args) //nolint:contextcheck // Cobra supplies the execution context to completion via cmd.Context().
	cmd, err := ncli.Execute(ctx, root)
	ncli.ConfigureFailure(output, cmd, args, issueFor(err))
	if writeErr := delivery.Err(); writeErr != nil {
		fmt.Fprintln(e.stderr, output.Diagnostic(ncli.ExitCode(writeErr), writeErr.Error()))
		return ncli.ExitCode(writeErr)
	}
	return reportExit(ctx, e.stderr, output, err)
}

func configureShell(root *cobra.Command, e env, args []string) {
	root.SetArgs(args)
	root.SetIn(e.stdin)
	root.SetOut(e.stdout)
	root.SetErr(e.stderr)
	ncli.Configure(root)
	configureInvocation(root)
	configureCompletion(root)
	// The interactive help accepts an ID. Preserve the published operator schema.
	if cmd, _, err := root.Find([]string{"diff"}); err == nil {
		cmd.Flags().Lookup("from").Usage = "旧快照 ID（对比基准）"
	}
}

func issueFor(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := term.IssueOf(err); ok {
		return err
	}
	var code string
	switch {
	case errors.Is(err, fabric.ErrIntent):
		code = "invalid_intent"
	case errors.Is(err, review.ErrIntentChanged):
		code = "intent_changed"
	case errors.Is(err, numbering.ErrExhausted):
		code = "resource_exhausted"
	case errors.Is(err, review.ErrTampered):
		code = "plan_drifted"
	default:
		return err
	}
	return term.WithIssue(err, term.Issue{Code: code})
}

func reportExit(ctx context.Context, stderr io.Writer, output *term.CommandOutput, err error) int {
	if err == nil {
		return ncli.ExitCode(nil)
	}
	if ctx.Err() != nil {
		_, _ = fmt.Fprintln(stderr, output.Diagnostic(ncli.ExitCode(ctx.Err()), "已中断"))
		return ncli.ExitCode(ctx.Err())
	}
	if errors.Is(err, ncli.ErrNoData) {
		_, _ = fmt.Fprintln(stderr, output.Diagnostic(ExitIncomplete, term.SingleLine(err.Error())))
		return ExitIncomplete
	}
	if code, ok := patrol.ExitCode(err); ok {
		return code
	}
	if xe, ok := errors.AsType[*exitError](err); ok {
		if xe.msg != "" {
			_, _ = fmt.Fprintln(stderr, output.Diagnostic(xe.code, xe.msg))
		}
		return xe.code
	}
	_, _ = fmt.Fprintln(stderr, output.Diagnostic(ncli.ExitCode(err), "错误："+err.Error()))
	return ncli.ExitCode(err)
}

func newRoot(e env) *cobra.Command {
	root := &cobra.Command{
		Use:           "fabric",
		Short:         "多区域 Cisco Nexus VXLAN EVPN Fabric 控制器",
		Long:          "多区域 Cisco Nexus VXLAN EVPN Fabric 控制器：采集并检查 fabric，按意图与基线规划配置，分批次安全下发。",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.Example = "  fabric status --environment lab --offline\n  fabric locate 10.10.20.8 --fabric dc1\n  fabric peers --layer underlay --issues\n  fabric gateway --vni 10120\n  fabric route 10.10.20.8 --switch leaf01 --vrf PROD\n  fabric cache import ./vxlan --environment lab\n  fabric change --show EXECUTION_ID --format markdown"
	root.Version = ncli.Version()
	root.PersistentFlags().String("environment", "", "设备清单与缓存所属环境")
	root.SetVersionTemplate("fabric {{.Version}}\n")
	root.PersistentFlags().Bool("json", false, "输出 JSON")
	root.PersistentFlags().String("settings", "", "工具运行设置 YAML 文件")
	root.PersistentFlags().Bool("no-settings", false, "仅跳过可选模块设置，保留环境配置与凭据")
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	layout := nbootstrap.Env{App: bootstrap.App, Environ: e.environ, Home: e.home}
	root.AddCommand(settings.Command(layout, settings.WithSnapshotIDs(func(body []byte) error {
		return bootstrap.ValidateSettings(layout, body)
	}, "snapshot", "backup_snapshot")))
	collector := newCollect(e)
	collector.AddCommand(newCollectRoute(e))
	root.AddCommand(
		newPatrol(layout), patrol.ReviewCommand("fabric", app.ReadPatrol, layout), newPeers(e), newGateway(e), newRoute(e),
		newParse(e), collector, newCache(e, cachecmd.Command), newCache(e, cachecmd.Snapshots), newCheck(e), newBackup(e), newBaseline(e),
		newAdopt(e), newIntent(e), newChange(e),
		newNetwork(e), newTenant(e), newSwitch(e), newPort(e), newAssign(e), newTemplate(e),
		newReference(e), newWorkflow(e), newWorkflowCommand(e, true), newRisk(e), newEvidence(e), newStatus(e), newDiff(e), newLocate(e), newPath(e), newTopology(e), newImpact(e), newCapacity(e),
	)
	(ncli.Workflows{
		Query:    []string{"workflow", "topology", "locate", "path", "route", "peers", "gateway"},
		Inspect:  []string{"patrol", "review", "status", "check", "diff", "impact", "capacity", "backup", "risk"},
		Collect:  []string{"collect", "workflow-refresh"},
		Evidence: []string{"cache", "snapshot", "parse", "evidence"},
		Intent:   []string{"reference", "adopt", "intent", "baseline", "network", "tenant", "switch", "port", "assign", "template"},
		Change:   []string{"change"},
		Settings: []string{"settings"},
	}).Apply(root)
	if e.operatorNetwork != "" {
		show, _, _ := root.Find([]string{"settings", "show"})
		show.RunE = e.showOperatorSettings
		group, _, _ := root.Find([]string{"snapshot"})
		e.bindSnapshotViews(group)
	}
	setDefaultArgs(root)
	configureQueries(root, e)
	bindDailyWorkflows(root, e)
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

// Preserve the native script for shell redirection and return it as a
// named artifact when the caller requests a machine document.
func configureCompletion(root *cobra.Command) {
	cmd, _, err := root.Find([]string{"completion"})
	if err != nil || cmd.RunE == nil {
		return
	}
	generate := cmd.RunE
	cmd.RunE = func(c *cobra.Command, args []string) error {
		if !jsonRequested(c) {
			return generate(c, args)
		}
		var script strings.Builder
		if args[0] == "bash" {
			if ncli.Discover(c.Context(), root, []string{"completion", "bash"}, &script, c.ErrOrStderr()) != 0 {
				return io.ErrShortWrite
			}
		} else {
			out := c.OutOrStdout()
			c.SetOut(&script)
			err := generate(c, args)
			c.SetOut(out)
			if err != nil {
				return err
			}
		}
		return writeJSON(c, map[string]string{"shell": args[0], "script": script.String()})
	}
}
