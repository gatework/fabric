package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func routeArgs(cmd *cobra.Command, q *app.RouteQuery, collect bool) {
	cmd.Flags().StringVar(&q.Region, "region", "", "限定区域")
	cmd.Flags().StringVar(&q.Switch, "switch", "", "交换机名称、清单 ID 或管理 IP")
	cmd.Flags().StringVar(&q.VRF, "vrf", "", "单个 VRF，默认路由域请写 default")
	if collect {
		_ = cmd.MarkFlagRequired("switch")
		_ = cmd.MarkFlagRequired("vrf")
	}
	cmd.ValidArgsFunction = cobra.NoFileCompletions
	cmd.Args = func(c *cobra.Command, args []string) error {
		if err := cobra.ExactArgs(1)(c, args); err != nil {
			return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
		}
		if collect && (q.Switch == "" || q.VRF == "") || c.Flags().Changed("vrf") && q.VRF == "" {
			return fmt.Errorf("%w: 点查需要 --switch 和 --vrf", ncli.ErrUsage)
		}
		if _, err := nxos.IPRouteCommand(args[0], cmp.Or(q.VRF, "default")); err != nil {
			return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
		}
		q.IP = args[0]
		return nil
	}
}

func newRoute(e env) *cobra.Command {
	var q app.RouteQuery
	var detail bool
	c := &cobra.Command{
		Use: "route IPv4", Long: "按设备和 VRF 查看 IPv4 最佳路由、ECMP 与丢弃路由。默认只查本地同一目的地址的记录。\n缺证时先按示例预览单台点查，人工确认后单独运行采集。结果仅代表 IP RIB。", Short: "离线查询指定目标的 IPv4 最佳路由、等价下一跳和丢弃路由",
		Example: "  fabric route 10.20.30.40\n  fabric route 10.20.30.40 --fabric dc1 --switch leaf01 --vrf PROD --detail\n  fabric collect route 10.20.30.40 --switch leaf01 --vrf PROD --dry-run",
		RunE: func(c *cobra.Command, _ []string) error {
			layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
			name, _ := c.Flags().GetString("environment")
			profile, err := layout.ReadEnvironment(c.Context(), name, "")
			if err != nil {
				return err
			}
			if profile != nil {
				q.TTL = profile.RuntimeTTL
				name = profile.Name
			}
			if name == "" {
				name = layout.EnvironmentName(profile)
			}
			q.Environment = name
			path, err := environment.Path(layout.DatabaseTarget(name), name)
			if err != nil {
				return err
			}
			if q.Collection == "" {
				q.Boundaries, err = app.LoadBoundaries(c.Context(), layout, name)
				if err != nil {
					return err
				}
			}
			if allow := operator.DeviceAuthorization(c.Context()); allow != nil {
				q.Allow = func(d device.Device) bool { return allow("fabric", d) }
			}
			rows, err := app.LookupRoutes(c.Context(), path, q)
			if err != nil {
				return err
			}
			return printRouteQuery(c, q, rows, detail)
		},
	}
	routeArgs(c, &q, false)
	c.Flags().StringVar(&q.Collection, "collection", "", "固定点查批次 ID，不回退至其他批次")
	c.Flags().BoolVar(&detail, "detail", false, "列出每个下一跳的协议、优先级和度量值")
	c.Flags().Bool("offline", true, "仅查询本地逐目标证据，不连接设备")
	ncli.SetCommandScope(c, "offline_read", "environment")
	ncli.SetResultSchema(c, "fabric.route.v1")
	return c
}

func printRouteQuery(c *cobra.Command, q app.RouteQuery, rows []app.RouteResult, detail bool) error {
	incomplete := len(rows) == 0 || slices.ContainsFunc(rows, func(r app.RouteResult) bool { return r.Stale || r.Status == "incomplete" })
	finding := slices.ContainsFunc(rows, func(r app.RouteResult) bool { return !r.Stale && (r.Status == "discard" || r.Status == "not_found") })
	if jsonRequested(c) {
		if err := writeJSON(c, map[string]any{"ip": q.IP, "routes": rows, "incomplete": incomplete, "findings": finding}); err != nil {
			return err
		}
	} else {
		w := c.OutOrStdout()
		if len(rows) == 0 {
			fmt.Fprintln(w, "证据不足，所选范围没有该目的地址的点查记录。")
		} else {
			fmt.Fprintf(w, "%s · %d 份 IPv4 RIB 点查记录，未核验硬件转发与 EVPN 前缀来源。\n", q.IP, len(rows))
			for _, r := range rows {
				printRoute(w, r, detail)
			}
		}
		if q.Collection == "" && incomplete {
			if q.Switch != "" && q.VRF != "" {
				args := []string{q.IP, "--switch", q.Switch, "--vrf", q.VRF, "--dry-run"}
				if q.Region != "" {
					args = append(args, "--fabric", q.Region)
				}
				fmt.Fprintln(w, "下一步（预览含配置读取）", strings.TrimSuffix(nextCommand(c, "collect route", args...), " --offline"))
			} else {
				fmt.Fprintln(w, "下一步 先指定 --switch 和 --vrf，再预览单台点查。")
			}
		}
	}
	if incomplete {
		return exit(ExitIncomplete, "IPv4 点查证据不足或过期")
	}
	if finding {
		return exit(ExitFindings, "存在明确无路由或丢弃下一跳")
	}
	return nil
}

func printRoute(w io.Writer, r app.RouteResult, detail bool) {
	status := map[string]string{"matched": "已匹配", "discard": "存在丢弃路径", "not_found": "设备明确返回无路由", "incomplete": "证据不完整"}[r.Status]
	if r.Route.Default {
		status += " · 默认路由"
	}
	if len(r.Route.NextHops) > 1 {
		status += fmt.Sprintf(" · ECMP %d", len(r.Route.NextHops))
	}
	if r.Stale {
		status += " · 历史证据，当前待核"
	}
	prefix := "—"
	if r.Route.Prefix.IsValid() {
		prefix = r.Route.Prefix.String()
	}
	fmt.Fprintf(w, "%s  %s  VRF %s  %s  %s\n", cmp.Or(r.Region, "未分组"), r.Switch, r.VRF, prefix, status)
	for _, h := range r.Route.NextHops {
		addr := h.Address
		if h.VRF != "" {
			addr += "%" + h.VRF
		}
		fmt.Fprintf(w, "  %s %s %s %s", h.Action, addr, h.Interface, h.Protocol)
		if detail {
			fmt.Fprintf(w, "  优先级 %d  度量 %d", h.Preference, h.Metric)
		}
		fmt.Fprintln(w)
	}
	at := "时间未知"
	if !r.ObservedAt.IsZero() {
		at = r.ObservedAt.Format(time.RFC3339)
	}
	fmt.Fprintf(w, "  %s  批次 %s\n", at, r.Collection)
}

func newCollectRoute(e env) *cobra.Command {
	var q app.RouteQuery
	var dry bool
	c := &cobra.Command{
		Use: "route IPv4", Short: "显式读取单台交换机的运行配置及指定 VRF、目标 IPv4 的最佳路由",
		Example: "  fabric collect route 10.20.30.40 --switch leaf01 --vrf PROD --dry-run",
		RunE:    func(c *cobra.Command, _ []string) error { return collectPoint(c, e, q, dry) },
	}
	routeArgs(c, &q, true)
	c.Flags().BoolVar(&dry, "dry-run", false, "预览设备和读取命令，不打开连接")
	ncli.SetCommandScope(c, "collect", "environment")
	ncli.SetFlagContract(c.Flags().Lookup("dry-run"), ncli.FlagContract{Effect: "plan"})
	ncli.SetResultSchema(c, "fabric.collect.route.v1")
	ncli.SetPreviewSchema(c, "fabric.collect.route.preview.v1")
	return c
}

func collectPoint(c *cobra.Command, e env, q app.RouteQuery, dry bool) error {
	if e.linked || e.operatorNetwork != "" {
		return operator.ErrDenied
	}
	if c.Flags().Changed("env-file") {
		return fmt.Errorf("%w: --env-file 与环境清单冲突", ncli.ErrUsage)
	}
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	name, _ := c.Flags().GetString("environment")
	profile, _, err := e.prepareCollection(c, layout, name, 1)
	if err != nil {
		return err
	}
	if profile == nil || profile.Inventory == "" {
		return fmt.Errorf("%w: 请指定有设备清单的 --environment", ncli.ErrUsage)
	}
	q.Environment = profile.Name
	ctx := c.Context()
	inv, err := inventory.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return err
	}
	intentPath, _ := ctx.Value(routeIntentKey{}).(string)
	intent, err := bootstrap.ReadIntent(ctx, intentPath)
	if err != nil {
		return err
	}
	d, area, ok := q.SelectPoint(intent, inv.All())
	if !ok || strings.TrimSpace(d.Name) == "" {
		return fmt.Errorf("%w: --switch 与 --fabric 须唯一匹配有主机名的 NX-OS 设备", ncli.ErrUsage)
	}
	targets := []device.Device{d}
	if err := authorizeCollection(ctx, targets); err != nil {
		return err
	}
	if err := collection.ValidateTargets(ctx, targets); err != nil {
		return err
	}
	if dry {
		return previewPoint(c, q, d, area)
	}
	ctx, finish, err := nboot.BeginRefresh(ctx, profile, "fabric", 1, false)
	if err != nil {
		return err
	}
	defer finish()
	started := time.Now().UTC()
	raw, opErr, closeErr := bootstrap.CollectRoute(ctx, layout, *profile, d, q.IP, q.VRF)
	row, err := app.PublishRoute(ctx, layout.DatabaseTarget(profile.Name), q, d, raw, started, opErr, closeErr)
	if err != nil {
		return errors.Join(err, opErr, closeErr)
	}
	if jsonRequested(c) {
		if err := writeJSON(c, map[string]any{"committed": true, "collection_id": row.Collection, "result": row}); err != nil {
			return err
		}
	} else {
		printRoute(c.OutOrStdout(), row, true)
		fmt.Fprintln(c.OutOrStdout(), "下一步", nextCommand(c, "route", q.IP, "--vrf", q.VRF, "--collection", row.Collection))
	}
	if err := errors.Join(opErr, closeErr); err != nil {
		return exit(ExitIncomplete, "点查失败，已保存本次回执：%v", err)
	}
	if row.Status == "incomplete" {
		return exit(ExitIncomplete, "点查回显不完整，已保存本次回执")
	}
	return nil
}

func previewPoint(c *cobra.Command, q app.RouteQuery, d device.Device, area string) error {

	cmd, err := nxos.IPRouteCommand(q.IP, q.VRF)
	if err != nil {
		return err
	}
	if jsonRequested(c) {
		return writeJSON(c, map[string]any{"targets": []device.Device{d}, "region": area, "ip": q.IP, "vrf": q.VRF, "commands": []string{nxos.RunningConfig, cmd}, "dry_run": true})
	}
	_, err = fmt.Fprintf(c.OutOrStdout(), "预览 · %s %s · 单台只读，未连接设备\n  %s\n  %s\n", area, d.Name, nxos.RunningConfig, cmd)
	return err
}
