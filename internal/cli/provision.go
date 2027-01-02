package cli

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/bootstrap"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/internal/review"
)

// changeFlags are shared by every intent-changing command.
type changeFlags struct {
	idempotency string
	confirm     string
	intent      string
	revision    string
	snapshot    string
	output      string
	save        bool
	record      recordFlags
}

func (f *changeFlags) bind(c *cobra.Command) {
	c.Args = cobra.NoArgs
	c.Short += "（默认预览）"
	c.Flags().Bool("dry-run", false, "显式预览，不更新意图或计划（默认行为）")
	c.Flags().BoolVar(&f.save, "save", false, "按预览版本保存本地意图及计划，不执行设备变更")
	c.MarkFlagsMutuallyExclusive("save", "dry-run")
	ncli.SetFlagContract(c.Flags().Lookup("save"), ncli.FlagContract{Requires: []string{"revision", "confirm"}, Effect: "plan+save"})
	c.Flags().StringVar(&f.intent, "intent", "", "预览用意图文件，显式保存时保留原文件 .bak")
	c.Flags().StringVar(&f.idempotency, "idempotency-key", "", "保存请求唯一键，脚本保存必填，重试时保持不变")
	c.Flags().StringVar(&f.revision, "revision", "", "预览回执中的意图文件 SHA-256；文件改变时拒绝保存")
	c.Flags().StringVar(&f.confirm, "confirm", "", "预览回执的 preview_digest，确认同一资源申请，仅用于本地保存")
	c.Flags().StringVar(&f.snapshot, "snapshot", "", "固定快照 ID：校验现网冲突，并为受影响的交换机生成计划")
	c.Flags().StringVarP(&f.output, "output", "o", "plans", "旧选项，计划位置由环境管理")
	_ = c.MarkFlagRequired("intent")
	f.record.bind(c)
}

func (f *changeFlags) planRoot(cmd *cobra.Command) string {
	if cmd.Flags().Changed("output") {
		return nboot.VersionedDir(f.output)
	}
	return f.output
}

type reviewedIntent struct {
	path, revision string
	original       []byte
	model          *fabric.Intent
}

func (f *changeFlags) readIntent(cmd *cobra.Command) (reviewedIntent, error) {
	var file reviewedIntent
	path, err := filepath.EvalSymlinks(f.intent)
	if err != nil {
		return file, exit(ExitError, "意图文件：%v", err)
	}
	file.path = path
	file.original, file.revision, err = disk.ReadFile(cmd.Context(), path, 16<<20)
	if err != nil {
		return file, exit(ExitError, "意图文件：%v", err)
	}
	if cmd.Flags().Changed("revision") {
		if !evidence.Digest(f.revision).Valid() {
			return file, exit(ExitError, "--revision 需要预览回执中的 64 位小写 SHA-256")
		}
		if file.revision != f.revision {
			return file, intentSaveError(cmd, review.ErrIntentChanged)
		}
	}
	file.model, err = fabric.DecodeIntent(file.original)
	return file, err
}

func intentSaveError(cmd *cobra.Command, err error) error {
	if !errors.Is(err, review.ErrIntentChanged) {
		return err
	}
	const message = "正式意图已改变，请先核对当前意图及上次保存结果"
	if jsonRequested(cmd) {
		if writeErr := writeJSON(cmd, map[string]any{"saved": false, "code": "intent_changed", "message": message}); writeErr != nil {
			return writeErr
		}
	}
	return exit(ExitIncomplete, "%s", message)
}

func (f *changeFlags) run(cmd *cobra.Command, e env, req provision.Request) error {
	var k review.SaveKey
	if err := f.validateMode(cmd, e); err != nil {
		return err
	}
	if f.save {
		key, replayed, err := f.submission(cmd, e, nil)
		if replayed || err != nil {
			return err
		}
		k = key
	}
	file, err := f.readIntent(cmd)
	if err != nil {
		return err
	}
	now := time.Now()
	rec, err := f.record.record(e, now)
	if err != nil {
		return err
	}
	preq := review.ProvisionRequest{Intent: file.model, Snapshot: snapshotDigest(f.snapshot), Request: req, Now: now, Change: rec}
	if f.snapshot != "" {
		if preq.Fleet, err = inventory.LoadSnapshot(cmd.Context(), f.snapshot, file.model, inventory.LoadOptions{Set: e.sets[f.snapshot],
			Dimensions: inventory.AssignmentDimensions(),
		}); err != nil {
			return err
		}
	}
	if err := bindFleet(cmd.Context(), e, preq.Fleet, e.sets[f.snapshot]); err != nil {
		return err
	}
	out, err := review.ProvisionContext(cmd.Context(), preq)
	if err != nil {
		return err
	}
	machine := jsonRequested(cmd)
	if !machine {
		printProvisioned(e, out)
	}
	if err := planOutcome(out.Bundle); err != nil {
		if machine {
			if writeErr := f.writeResult(cmd, out, review.ProvisionReceipt{Revision: file.revision}); writeErr != nil {
				return writeErr
			}
		}
		return err
	}
	preview, err := f.checkPreview(cmd, e, file, rec, nil, out)
	if err != nil {
		return err
	}
	if !f.save {
		if machine {
			return f.writeResult(cmd, out, preview)
		}
		return printSaveHint(cmd, e.stdout, preview, string(snapshotDigest(f.snapshot)), provisionHandoff(cmd, out, preview))
	}
	receipt, err := f.saveConfirmed(cmd, e, k, file, out)
	if err != nil || receipt.Replayed {
		return err
	}
	if machine {
		return f.writeResult(cmd, out, receipt)
	}
	path := receipt.Path
	_, _ = fmt.Fprintf(e.stdout, "\n意图已更新：%s（旧版本 %s.bak）\n", f.intent, file.path)
	if path != "" {
		_, _ = fmt.Fprintf(e.stdout, "计划 %s 已写入 %s\n", receipt.PlanID, path)
	}
	return printProvisionHandoff(e.stdout, provisionHandoff(cmd, out, receipt))
}

func (f *changeFlags) writeResult(cmd *cobra.Command, out *review.Provisioned, r review.ProvisionReceipt) error {
	doc := map[string]any{
		"changes": out.Result, "dry_run": !f.save, "saved": r.Saved, "plan_path": r.Path, "unobserved": out.Unobserved, "revision": r.Revision,
		"handoff": provisionHandoff(cmd, out, r),
	}
	if r.PreviewDigest != "" {
		doc["preview_digest"], doc["confirmed"] = r.PreviewDigest, r.Confirmed
	}
	if id := snapshotDigest(f.snapshot); id.Valid() {
		doc["snapshot"] = id
	}
	if r.Committed {
		doc["request_id"] = r.RequestID
		doc["committed"], doc["intent_digest"], doc["phase"] = true, r.IntentDigest, r.Phase
	}
	if out.Bundle != nil {
		doc["plan"] = reviewBundle(out.Bundle)
		doc["refused"] = out.Bundle.Refused
		if r.PlanID != "" {
			doc["plan_id"], doc["indexed"] = r.PlanID, true
		}
	}
	return writeJSON(cmd, doc)
}

func printProvisioned(e env, p *review.Provisioned) {
	w := e.stdout
	_, _ = fmt.Fprintf(w, "区域 %s 的意图变更：\n", p.Result.Region)
	for _, c := range p.Result.Changes {
		_, _ = fmt.Fprintf(w, "  + %s\n", c.Detail)
	}
	if len(p.Result.Allocated) > 0 {
		_, _ = fmt.Fprintln(w, "自动分配：")
		for _, a := range p.Result.Allocated {
			_, _ = fmt.Fprintf(w, "  %s = %s\n", a.What, a.Value)
		}
	}
	_, _ = fmt.Fprintf(w, "受影响交换机：%s\n", strings.Join(p.Result.Affected, ", "))
	for _, name := range p.Unobserved {
		_, _ = fmt.Fprintf(w, "  %s 无采集数据：新设备用 fabric switch day0 --name %s 导出初始配置，上线后采集再规划\n", name, name)
	}
	if p.Bundle != nil {
		_, _ = fmt.Fprintln(w)
		printBundle(e, p.Bundle)
	}
}

// Check the CLI's integer values before converting to the narrower intent
// types. Zero requests automatic allocation on the add commands.
func validateNetworkIDs(vlan, vni uint) error {
	if vlan > uint(fabric.MaxVLAN) || vni > uint(fabric.MaxVNI) {
		return exit(ExitError, "VLAN 须在 0–%d 范围内，VNI 须在 0–%d 范围内", fabric.MaxVLAN, fabric.MaxVNI)
	}
	return nil
}

func newNetwork(e env) *cobra.Command {
	c := &cobra.Command{Use: "network", Short: "分布式网关（网络）管理"}
	var f changeFlags
	var q provision.AddNetwork
	var vlan, vni uint
	var gateway string
	add := &cobra.Command{
		Use:   "add",
		Short: "新增分布式网关：VLAN + L2VNI + anycast 网关，默认范围为区域内全部 VTEP",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateNetworkIDs(vlan, vni); err != nil {
				return err
			}
			q.VLAN, q.VNI = fabric.VLAN(vlan), fabric.VNI(vni)
			if gateway != "" {
				p, err := netip.ParsePrefix(gateway)
				if err != nil {
					return exit(ExitError, "网关 %q 无效，格式如 10.1.44.1/24", gateway)
				}
				q.Gateway = p
			}
			return f.run(cmd, e, q)
		},
	}
	f.bind(add)
	add.Flags().StringVar(&q.Region, "region", "", "区域")
	add.Flags().UintVar(&vlan, "vlan", 0, "VLAN（省略则自动分配）")
	add.Flags().UintVar(&vni, "vni", 0, "L2VNI（省略则按区域编号规则）")
	add.Flags().StringVar(&q.Name, "name", "", "网络名称（VLAN name）")
	add.Flags().StringVar(&q.Tenant, "tenant", "", "租户 VRF")
	add.Flags().StringVar(&gateway, "gateway", "", "anycast 网关地址/掩码；省略为纯二层网络")
	add.Flags().StringVar(&q.ACLIn, "acl-in", "", "网关入方向 ACL")
	add.Flags().StringSliceVar(&q.Switches, "switch", nil, "只下发到这些 VTEP（默认全部）")
	_ = add.MarkFlagRequired("region")

	var rf changeFlags
	var rq provision.RemoveNetwork
	var rvlan uint
	remove := &cobra.Command{
		Use:   "remove",
		Short: "下线网络（仍有端口承载或终端在线时拒绝）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateNetworkIDs(rvlan, 0); err != nil {
				return err
			}
			rq.VLAN = fabric.VLAN(rvlan)
			return rf.run(cmd, e, rq)
		},
	}
	rf.bind(remove)
	remove.Flags().StringVar(&rq.Region, "region", "", "区域")
	remove.Flags().UintVar(&rvlan, "vlan", 0, "VLAN")
	remove.Flags().BoolVar(&rq.Force, "force", false, "仍有在线终端时也下线")
	_ = remove.MarkFlagRequired("region")
	_ = remove.MarkFlagRequired("vlan")
	c.AddCommand(add, remove)
	return c
}

func newTenant(e env) *cobra.Command {
	c := &cobra.Command{Use: "tenant", Short: "租户 VRF 管理"}
	var f changeFlags
	var q provision.AddTenant
	var vni, vlan uint
	add := &cobra.Command{
		Use:   "add",
		Short: "新增租户 VRF（L3VNI 与核心 VLAN 可自动分配）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateNetworkIDs(vlan, vni); err != nil {
				return err
			}
			q.L3VNI, q.VLAN = fabric.VNI(vni), fabric.VLAN(vlan)
			return f.run(cmd, e, q)
		},
	}
	f.bind(add)
	add.Flags().StringVar(&q.Region, "region", "", "区域")
	add.Flags().StringVar(&q.Name, "name", "", "租户名称")
	add.Flags().UintVar(&vni, "l3vni", 0, "L3VNI（省略则自动分配）")
	add.Flags().UintVar(&vlan, "vlan", 0, "核心 VLAN（省略则自动分配）")
	_ = add.MarkFlagRequired("region")
	_ = add.MarkFlagRequired("name")
	c.AddCommand(add)
	return c
}

// parseUplink reads "Eth1/49=SPN01:Eth1/3".
func parseUplink(s string) (provision.Uplink, error) {
	local, remote, ok := strings.Cut(s, "=")
	sw, port, ok2 := strings.Cut(remote, ":")
	if !ok || !ok2 || local == "" || sw == "" || port == "" {
		return provision.Uplink{}, exit(ExitError, "上联 %q 格式应为 本端口=对端交换机:对端口", s)
	}
	return provision.Uplink{Local: local, Remote: sw, RemotePort: port}, nil
}

// parseMembers reads repeated "SWITCH:PORT".
func parseMembers(list []string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, m := range list {
		sw, port, ok := strings.Cut(m, ":")
		if !ok || sw == "" || port == "" {
			return nil, exit(ExitError, "成员口 %q 格式应为 交换机:端口", m)
		}
		out[sw] = append(out[sw], port)
	}
	return out, nil
}

func newSwitch(e env) *cobra.Command {
	c := &cobra.Command{Use: "switch", Short: "交换机详情、上线、下线与 day-0 配置"}
	c.AddCommand(newSwitchShow(e), newSwitchAdd(e), newSwitchRemove(e), newSwitchDay0(e))
	return c
}

func newSwitchAdd(e env) *cobra.Command {
	var f changeFlags
	var q provision.AddSwitch
	var mgmt, role, peerLink string
	var uplinks, peerPorts []string
	c := &cobra.Command{
		Use:   "add",
		Short: "登记交换机：配置 fabric 节点或登记独立二层带外设备",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			if q.Mgmt, err = netip.ParseAddr(mgmt); err != nil {
				return exit(ExitError, "管理地址 %q 无效", mgmt)
			}
			if q.Role, err = fabric.ParseRole(role); err != nil {
				return exit(ExitError, "角色应为 leaf、border、spine 或 oob")
			}
			if err := q.PeerLink.UnmarshalText([]byte(peerLink)); err != nil {
				return exit(ExitError, "peer-link 应为 virtual 或 physical")
			}
			for _, u := range uplinks {
				up, err := parseUplink(u)
				if err != nil {
					return err
				}
				q.Uplinks = append(q.Uplinks, up)
			}
			if q.PeerLinkPorts, err = parseMembers(peerPorts); err != nil {
				return err
			}
			return f.run(cmd, e, q)
		},
	}
	f.bind(c)
	c.Flags().StringVar(&q.Region, "region", "", "区域")
	c.Flags().StringVar(&q.Name, "name", "", "交换机名称（即 hostname）")
	c.Flags().StringVar(&mgmt, "mgmt", "", "管理地址")
	c.Flags().StringVar(&role, "role", "leaf", "角色：leaf、border、spine、oob")
	c.Flags().StringVar(&q.Model, "model", "", "型号")
	c.Flags().StringSliceVar(&uplinks, "uplink", nil, "互联：本端口=对端交换机:对端口，可重复")
	c.Flags().StringVar(&q.VPCPeer, "vpc-peer", "", "与这台已有交换机组成 vPC")
	c.Flags().StringVar(&peerLink, "peer-link", "virtual", "vPC peer-link：virtual 或 physical")
	c.Flags().StringSliceVar(&peerPorts, "peer-link-port", nil, "物理 peer-link 成员口：交换机:端口，可重复")
	_ = c.MarkFlagRequired("region")
	_ = c.MarkFlagRequired("name")
	_ = c.MarkFlagRequired("mgmt")
	return c
}

func newSwitchRemove(e env) *cobra.Command {
	var f changeFlags
	var q provision.RemoveSwitch
	c := &cobra.Command{
		Use:   "remove",
		Short: "交换机下线：释放对端互联口、解除 vPC、删除 spine 上的显式邻居",
		RunE:  func(cmd *cobra.Command, _ []string) error { return f.run(cmd, e, q) },
	}
	f.bind(c)
	c.Flags().StringVar(&q.Name, "name", "", "交换机名称")
	_ = c.MarkFlagRequired("name")
	return c
}

func newSwitchDay0(e env) *cobra.Command {
	var intentPath, name, output string
	c := &cobra.Command{
		Use:   "day0",
		Short: "导出新交换机的完整 day-0 配置（POAP 或 console 粘贴）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			in, err := bootstrap.ReadIntent(cmd.Context(), intentPath)
			if err != nil {
				return err
			}
			text, err := review.Day0(in, name)
			if errors.Is(err, provision.ErrNotFound) || errors.Is(err, provision.ErrUnderlay) || errors.Is(err, review.ErrNoIntent) {
				return exit(ExitError, "%s", err)
			}
			if err != nil {
				return err
			}
			return writeOutput(cmd, output, []byte(text))
		},
	}
	c.Flags().StringVar(&intentPath, "intent", "", "意图文件")
	c.Flags().StringVar(&name, "name", "", "交换机名称")
	c.Flags().StringVarP(&output, "output", "o", "-", "输出文件")
	_ = c.MarkFlagRequired("intent")
	_ = c.MarkFlagRequired("name")
	return c
}

func newPort(e env) *cobra.Command {
	c := &cobra.Command{Use: "port", Short: "接入端口分配、回收与空闲端口查询"}
	c.AddCommand(newPortRelease(e), newPortFree(e))
	return c
}

func newPortRelease(e env) *cobra.Command {
	var f changeFlags
	var q provision.ReleasePort
	c := &cobra.Command{
		Use:   "release",
		Short: "回收端口：从意图删除，端口恢复出厂并关闭（聚合按整体回收）",
		RunE:  func(cmd *cobra.Command, _ []string) error { return f.run(cmd, e, q) },
	}
	f.bind(c)
	c.Flags().StringVar(&q.Switch, "switch", "", "交换机")
	c.Flags().StringVar(&q.Interface, "port", "", "端口或 port-channel")
	_ = c.MarkFlagRequired("switch")
	_ = c.MarkFlagRequired("port")
	return c
}

func newPortFree(e env) *cobra.Command {
	var ff fleetReadFlags
	var name string
	c := &cobra.Command{
		Use:   "free",
		Short: "列出可分配端口：空闲、已接入未纳管（up 或学到 MAC）、已预留或证据不足的端口分组显示",
		RunE: ff.query(e, inventory.AssignmentDimensions(), func(cmd *cobra.Command, _ []string, fleet *inventory.Fleet) error {
			free, err := provision.Free(fleet.Intent, provision.NewObservation(fleet.Switches), name)
			if err != nil {
				return err
			}
			if jsonRequested(cmd) {
				if err := ncli.WriteCommandResult(cmd, free, fleet.Freshness); err != nil {
					return err
				}
			} else {
				printFreePorts(e.stdout, name, free)
			}
			for _, p := range free {
				if pendingPort(p) {
					return incompleteResult(p.Reason, targetReason(p.Reason))
				}
			}
			return nil
		}),
	}
	ff.bindRead(c, true)
	c.Flags().StringVar(&name, "switch", "", "交换机")
	_ = c.MarkFlagRequired("switch")
	return c
}

func orDashCLI(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func pendingPort(p provision.FreePort) bool {
	return p.Reason == "neighbor_conflict" || p.Reason == "neighbor_missing" || p.Reason == "incomplete_evidence"
}

// printFreePorts groups the ports nothing configures: quiet ones can be
// assigned, connected ones need identity checks, described ones are probably
// reserved.
func printFreePorts(w io.Writer, name string, free []provision.FreePort) {
	var quiet, connected, reserved []string
	pending := map[string][]string{}
	for _, p := range free {
		switch {
		case pendingPort(p):
			pending[p.Reason] = append(pending[p.Reason], p.Interface)
		case p.Status == "up" || p.MACs > 0:
			s := p.Interface + " " + orDashCLI(p.Status)
			if p.MACs > 0 {
				s += fmt.Sprintf("，%d 个 MAC", p.MACs)
			}
			connected = append(connected, s)
		case p.Available:
			if p.Described {
				reserved = append(reserved, p.Interface)
			} else {
				quiet = append(quiet, p.Interface)
			}
		default:
			reserved = append(reserved, p.Interface+" "+p.Status+"（"+targetReason(p.Reason)+"）")
		}
	}
	_, _ = fmt.Fprintf(w, "%s：可直接分配 %d 个，已接入未纳管 %d 个，预留或待核 %d 个\n", name, len(quiet), len(connected), len(free)-len(quiet)-len(connected))
	for _, reason := range []string{"neighbor_missing", "neighbor_conflict", "incomplete_evidence"} {
		if ports := pending[reason]; len(ports) > 0 {
			_, _ = fmt.Fprintf(w, "  待核（%s）  %s\n", targetReason(reason), strings.Join(ports, " "))
		}
	}
	if len(quiet) > 0 {
		_, _ = fmt.Fprintf(w, "  可直接分配：%s\n", strings.Join(quiet, " "))
	}
	if len(connected) > 0 {
		_, _ = fmt.Fprintf(w, "  已接入未纳管（使用 fabric locate 核对身份后指定 --expect-mac 或 --expect-neighbor）：\n    %s\n", strings.Join(connected, "\n    "))
	}
	if len(reserved) > 0 {
		_, _ = fmt.Fprintf(w, "  预留或证据不足：%s\n", strings.Join(reserved, " "))
	}
}
