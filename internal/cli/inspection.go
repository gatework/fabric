package cli

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric"

	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/fleet"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"
)

type inspectionFlags struct {
	read                                              fleetReadFlags
	region, sw, layer, protocol, peer, vrf, vni, vlan string
	issues, detail, failuresOnly                      bool
}

func newPeers(e env) *cobra.Command {
	q := &inspectionFlags{}
	cmd := &cobra.Command{
		Use:     "peers",
		Short:   "邻居检查：OSPF 双端身份、BGP EVPN、NVE 与 vPC",
		Long:    "按区域验证有向邻接。Underlay 包含端口、LLDP（优先）、CDP 和 OSPF，Overlay 包含 BGP EVPN、NVE 和 vPC。\n未声明底层设计时只报告观测，不假设全互联。--switch 仅读取本机，未采对端时双端结论待核。",
		Example: "  fabric peers --layer underlay --issues\n  fabric peers --fabric dc1 --protocol bgp --detail\n  fabric peers --switch leaf01 --peer 172.16.1.10",
	}
	f := cmd.Flags()
	f.StringVar(&q.layer, "layer", "", "网络层次（underlay、overlay）")
	f.StringVar(&q.protocol, "protocol", "", "协议（lldp、cdp、ospf、bgp、nve、vpc），bgp 仅指 BGP EVPN")
	f.StringVar(&q.peer, "peer", "", "对端设备名、Router ID 或 VTEP 地址")
	ncli.SetChoices(f.Lookup("layer"), "underlay", "overlay")
	ncli.SetChoices(f.Lookup("protocol"), "lldp", "cdp", "ospf", "bgp", "nve", "vpc")
	completeSwitches(e, cmd, "peer")
	return q.bind(e, cmd)
}

func newGateway(e env) *cobra.Command {
	q := &inspectionFlags{}
	cmd := &cobra.Command{
		Use:     "gateway",
		Short:   "分布式网关检查：部署范围、SVI、Anycast MAC、VRF 和 VNI",
		Long:    "按意图成员检查分布式网关与运行状态。仅有备份时展示配置差异，缺少运行表不推断转发状态。\nVNI、VRF 过滤优先使用声明值，错配的设备仍显示。",
		Example: "  fabric gateway --issues\n  fabric gateway --fabric dc1 --vrf PROD --vni 10120 --detail",
	}
	f := cmd.Flags()
	f.StringVar(&q.vrf, "vrf", "", "租户 VRF")
	f.StringVar(&q.vni, "vni", "", "二层 VNI")
	f.StringVar(&q.vlan, "vlan", "", "本地 VLAN")
	return q.bind(e, cmd)
}

func (q *inspectionFlags) bind(e env, cmd *cobra.Command) *cobra.Command {
	q.read.bindRead(cmd, false)
	f := cmd.Flags()
	f.StringVar(&q.region, "region", "", "限定 Fabric 区域")
	f.StringVar(&q.sw, "switch", "", "只读取指定交换机")
	f.BoolVar(&q.detail, "detail", false, "显示全部检查项")
	f.BoolVar(&q.issues, "issues", false, "明细只显示异常、差异和缺证，保留总览")
	f.BoolVar(&q.failuresOnly, "failures-only", false, "明细只显示已确认异常，保留总览和退出码")
	cmd.MarkFlagsMutuallyExclusive("issues", "failures-only")
	f.Bool("json", false, "输出 JSON")
	ncli.SetResultSchema(cmd, "fabric."+cmd.Name()+".v1")
	cmd.Args = q.validate
	cmd.RunE = func(c *cobra.Command, args []string) error {
		dims := q.dimensions(c.Name())
		return q.read.query(e, dims, func(c *cobra.Command, _ []string, f *fleet.Fleet) error {
			return q.render(c, e, f)
		})(c, args)
	}
	return cmd
}

func (q *inspectionFlags) validate(cmd *cobra.Command, args []string) error {
	if err := cobra.NoArgs(cmd, args); err != nil {
		return err
	}
	for _, name := range []string{"switch", "peer", "vrf", "layer", "protocol", "vni", "vlan"} {
		if f := cmd.Flags().Lookup(name); f != nil && f.Changed && strings.TrimSpace(f.Value.String()) == "" {
			return fmt.Errorf("%w: --%s 不能为空", ncli.ErrUsage, name)
		}
	}
	if q.vni != "" {
		v, err := fabric.ParseVNI(q.vni)
		if err != nil {
			return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
		}
		q.vni = v.String()
	}
	if q.vlan != "" {
		v, err := fabric.ParseVLAN(q.vlan)
		if err != nil {
			return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
		}
		q.vlan = v.String()
	}
	if q.layer != "" && q.layer != "underlay" && q.layer != "overlay" {
		return fmt.Errorf("%w: --layer 需要 underlay 或 overlay", ncli.ErrUsage)
	}
	if !assure.ValidPeerFilter(q.layer, q.protocol) {
		return fmt.Errorf("%w: --protocol 无效或与 --layer 不匹配", ncli.ErrUsage)
	}
	return nil
}

func (q *inspectionFlags) dimensions(action string) []evidence.Dimension {
	if action == "gateway" {
		return assure.GatewayDimensions()
	}
	return assure.SelectedPeerDimensions(q.layer, q.protocol)
}

func (q *inspectionFlags) match(row assure.Inspection) bool {
	if q.sw != "" && q.sw != row.Switch || q.layer != "" && q.layer != row.Layer ||
		q.protocol != "" && q.protocol != row.Protocol {
		return false
	}
	if q.peer != "" && row.Address != q.peer && !slices.Contains(strings.Split(row.Peer, ","), q.peer) {
		return false
	}
	if row.Reason == "configuration_unavailable" && row.VNI == 0 {
		return true
	}
	return row.MatchesVRF(q.vrf) && (q.vlan == "" || q.vlan == row.VLAN.String()) && (q.vni == "" || q.vni == row.VNI.String())
}

type inspectionReport struct {
	Status      string              `json:"status"`
	Total       int                 `json:"total"`
	Failed      int                 `json:"failed"`
	Unknown     int                 `json:"unknown"`
	Differences int                 `json:"differences"`
	Observed    int                 `json:"observed"`
	Rows        []assure.Inspection `json:"rows"`
}

func inspectionRegions(f *fleet.Fleet) []string {
	regions := f.Regions()
	if f.Intent != nil {
		for _, r := range f.Intent.Regions {
			if !slices.Contains(regions, r.Name) && slices.ContainsFunc(r.Switches, func(s *fabric.Switch) bool { return f.Selected(s.Mgmt.Addr) }) {
				regions = append(regions, r.Name)
			}
		}
	}
	return regions
}

func (report *inspectionReport) add(row assure.Inspection, q *inspectionFlags) {
	report.Total++
	switch row.Status {
	case "unknown":
		report.Unknown++
	case "fail":
		report.Failed++
	case "observed":
		report.Observed++
		if row.Reason == "divergent" || row.Reason == "gateway_not_observed" {
			report.Differences++
		}
	}
	if q.failuresOnly && row.Status != "fail" {
		return
	}
	if !q.issues || row.Status == "fail" || row.Status == "unknown" || row.Reason == "divergent" || row.Reason == "gateway_not_observed" {
		report.Rows = append(report.Rows, row)
	}
}

func (q *inspectionFlags) render(c *cobra.Command, e env, f *fleet.Fleet) error {
	inspect := assure.InspectPeers
	if c.Name() == "gateway" {
		inspect = assure.InspectGateways
	}
	report := inspectionReport{Rows: []assure.Inspection{}}
	partial := f.ReadFailed || f.RuntimeSkewed() || slices.ContainsFunc(f.Freshness, degradedTopologySource)
	for _, name := range inspectionRegions(f) {
		if q.region != "" && name != q.region {
			continue
		}
		var r *fabric.Region
		if f.Intent != nil {
			r, _ = f.Intent.Region(name)
		}
		for _, row := range inspect(name, r, f.Members(name)) {
			if !q.match(row) {
				continue
			}
			if r != nil {
				if s, ok := r.Switch(row.Switch); ok && !f.Selected(s.Mgmt.Addr) {
					continue
				}
			}
			report.add(row, q)
		}
	}
	switch {
	case partial || report.Unknown > 0 || report.Total == 0:
		report.Status = "unknown"
	case report.Failed > 0 || report.Differences > 0:
		report.Status = "fail"
	case report.Observed > 0:
		report.Status = "observed"
	default:
		report.Status = "ok"
	}
	if jsonRequested(c) {
		if err := ncli.WriteCommandResult(c, report, f.Freshness); err != nil {
			return err
		}
	} else {
		assure.Prioritize(report.Rows)
		q.print(c, e, f, report)
	}
	switch report.Status {
	case "unknown":
		return incompleteResult("evidence_incomplete", "当前范围缺少完整、可关联的证据")
	case "fail":
		return exit(ExitFindings, "")
	}
	return nil
}

var inspectionReasons = map[string]string{
	"neighbor_conflict": "邻居证据冲突",
	"reverse_wrong_asn": "反向 ASN 不符", "reverse_no_prefixes": "反向未收到前缀", "reverse_conflicting_rows": "反向记录冲突",
	"wrong_peer": "对端身份不符", "missing_peer": "缺少预期对端", "not_full": "未达 FULL",
	"wrong_process_or_vrf": "进程或 VRF 不符", "conflicting_rows": "多条冲突记录", "identity_unknown": "身份待核",
	"one_way": "单向异常", "reverse_unavailable": "缺对端证据", "link_unavailable": "链路证据不足", "link_mismatch": "链路不符",
	"ospf_unavailable": "缺 OSPF 表", "bgp_unavailable": "缺 BGP EVPN 表", "nve_unavailable": "缺 NVE 对端表",
	"vpc_unavailable": "vPC 待核", "vpc_inconsistent": "vPC 异常", "wrong_domain": "vPC 域不符",
	"no_prefixes": "未收到前缀", "not_established": "未建立", "wrong_asn": "ASN 不符", "nve_down": "NVE 未上线",
	"vni_down": "VNI 未上线", "svi_down": "SVI 未上线", "vni_unavailable": "缺 VNI 证据", "svi_unavailable": "缺 SVI 运行证据",
	"configuration_unavailable": "缺完整配置", "mismatch": "与预期不符", "missing_svi": "缺少 SVI", "missing_vni": "缺少 VNI",
	"extra_gateway": "额外网关", "divergent": "观测有差异", "no_intent": "仅观测", "unmanaged": "非受管项",
	"gateway_not_observed": "未观测到网关",
}

func (q *inspectionFlags) print(c *cobra.Command, e env, f *fleet.Fleet, r inspectionReport) {
	label := map[string]string{"ok": "已核验", "unknown": "待核", "observed": "仅观测", "fail": "发现异常"}
	w := e.stdout
	_ = term.Printf(w, "%s  检查 %d 项，异常 %d，差异 %d，缺证 %d，仅观测 %d\n", label[r.Status], r.Total, r.Failed, r.Differences, r.Unknown, r.Observed)
	if r.Total == 0 {
		_ = term.Printf(w, "当前范围未观测到匹配记录。\n")
	}
	if f.RuntimeSkewed() {
		_ = term.Printf(w, "运行证据跨度超过 5 分钟，需同时复核两端。\n")
	}
	if f.Intent == nil {
		_ = term.Printf(w, "无声明意图，成员完整性待核。\n")
	}
	var oldest time.Time
	for _, entry := range f.Freshness {
		if !entry.Oldest.IsZero() && (oldest.IsZero() || entry.Oldest.Before(oldest)) {
			oldest = entry.Oldest
		}
	}
	if !oldest.IsZero() {
		_ = term.Printf(w, "最早采样 %s\n", oldest.UTC().Format(time.RFC3339))
	}
	table := term.NewTable("Fabric", "设备", "检查项", "对端 / 网络", "接口", "结果", "期望", "观测")
	for _, row := range r.Rows {
		name := row.Region
		if _, err := netip.ParsePrefix(name); err == nil && f.Intent == nil {
			name += "(推断)"
		}
		who := strings.TrimSpace(row.Peer + " " + row.Address)
		if row.VNI != 0 {
			who = strings.TrimSpace(row.VRF + " VNI " + row.VNI.String())
		}
		table.Add(name, row.Switch, row.Item, term.Dash(who), term.Dash(row.Interface), cmp.Or(inspectionReasons[row.Reason], label[row.Status]), term.Dash(row.Expected), term.Dash(row.Actual))
	}
	limit := 12
	if q.detail {
		limit = 0
	}
	if len(r.Rows) > 0 {
		if omitted, _ := table.Render(w, limit); omitted > 0 {
			_ = term.Printf(w, "另有 %d 项，使用 --detail 展开。\n", omitted)
		}
	}
	args := []string{"--detail"}
	for _, name := range []string{"region", "switch", "layer", "protocol", "peer", "vrf", "vlan", "vni"} {
		if flag := c.Flags().Lookup(name); flag != nil && flag.Changed {
			args = append(args, "--"+name, flag.Value.String())
		}
	}
	if q.failuresOnly && r.Failed > 0 {
		args = append(args, "--failures-only")
	} else if q.issues || r.Unknown+r.Failed+r.Differences > 0 {
		args = append(args, "--issues")
	}
	if !q.detail || (!q.issues && !q.failuresOnly && r.Unknown+r.Failed+r.Differences > 0) {
		_ = term.Printf(w, "下一步  %s\n", nextCommand(c, c.Name(), args...))
	}
}

// Keep legacy metrics comparable while identifying the inferred denominator.
func peerAssumptions(c *cobra.Command, e env, f *fleet.Fleet) {
	region, _ := c.Flags().GetString("region")
	var inferred []string
	for _, name := range f.Regions() {
		if region != "" && name != region {
			continue
		}
		if f.Intent != nil {
			if r, ok := f.Intent.Region(name); ok && r.Underlay != nil {
				continue
			}
		}
		inferred = append(inferred, name)
	}
	if len(inferred) == 0 {
		return
	}
	args := []string{"--layer", "overlay"}
	if len(inferred) == 1 {
		args = append([]string{"--fabric", inferred[0]}, args...)
	}
	if sw, _ := c.Flags().GetString("switch"); sw != "" {
		args = append(args, "--switch", sw)
	}
	_ = term.Printf(e.stdout, "区域 %s 的 RR 与 VTEP 全互联预期来自推断，请核对设计。\n查看观测  %s\n", strings.Join(inferred, "、"), nextCommand(c, "peers", args...))
}
