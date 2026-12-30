package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/internal/review"
	ncli "github.com/gatework/netops/v2/cli"
)

type assignFlags struct {
	changeFlags
	file, sw, port, mac, neighbor string
	members                       []string
	link                          provision.AccessLink
	extend, edge                  bool
	scope                         provision.AccessScope
}

func newAssign(e env) *cobra.Command {
	var f assignFlags
	c := &cobra.Command{
		Use: "assign", Short: "预览服务器接线和端口配置，--save 登记分配并生成本地计划",
		Example: "  fabric assign --server APP01 --network PROD --dual\n" +
			"  fabric assign --switch LEAF01 --port Eth1/10 --vlans 100\n" +
			"  fabric assign --member LEAF01:Eth1/10,LEAF02:Eth1/10 --mode trunk --vlans 100,200\n" +
			"  fabric assign --file servers.xlsx --snapshot SNAPSHOT_ID --save --revision SHA256 --confirm PREVIEW_DIGEST --idempotency-key REQUEST_ID",
		RunE: func(cmd *cobra.Command, _ []string) error { return f.runAssign(cmd, e) },
	}
	f.bind(c)
	c.Flags().StringVar(&f.file, "file", "", "已填写的 YAML 或 Excel 文件")
	c.Flags().BoolVar(&f.extend, "extend-networks", false, "允许本次申请将已声明网络扩展到目标 VTEP")
	c.Flags().StringVar(&f.link.Profile, "profile", "", "端口模板")
	c.Flags().IntVar(&f.link.MTU, "mtu", 0, "端口 MTU")
	c.Flags().BoolVar(&f.edge, "edge", false, "设置生成树边缘端口")
	c.Flags().StringVar(&f.sw, "switch", "", "物理口所在交换机，推荐时可限定其中一台")
	c.Flags().StringVar(&f.port, "port", "", "物理接口名，auto 表示推荐空闲口")
	c.Flags().StringSliceVar(&f.members, "member", nil, "聚合成员 交换机:端口，可重复或用逗号分隔，端口可填 auto")
	c.Flags().StringVar(&f.link.ID, "link", "link-1", "服务器内唯一的接线组名称")
	c.Flags().StringVar(&f.link.Server, "server", "", "服务器名称")
	c.Flags().StringVar(&f.link.Plane, "plane", "", "接入平面，按网络推荐时须匹配交换机 labels.plane")
	c.Flags().StringVar(&f.scope.Network, "network", "", "按已声明的网络名推荐接入端口，需指定 --server")
	c.Flags().BoolVar(&f.scope.Dual, "dual", false, "按网络推荐时，要求已登记的同组 vPC 双归接入")
	c.Flags().StringVar(&f.scope.Region, "region", "", "限制推荐网络所在区域")
	c.Flags().StringVar(&f.scope.Tenant, "tenant", "", "限制推荐网络所属租户")
	c.Flags().IntVar(&f.scope.VLAN, "vlan", 0, "限定同名网络的 VLAN")
	c.Flags().IntVar(&f.scope.VPCDomain, "vpc-domain", 0, "双归推荐只考虑指定 vPC 域")
	c.Flags().StringVar(&f.link.Mode, "mode", "access", "access 或 trunk")
	c.Flags().StringVar(&f.link.VLANs, "vlans", "", "已就绪的 VLAN，如 100 或 100,200-205")
	c.Flags().IntVar(&f.link.NativeVLAN, "native-vlan", 0, "trunk 的 native VLAN")
	c.Flags().IntVar(&f.link.PortChannel, "port-channel", 0, "聚合编号，省略则自动分配")
	c.Flags().StringVar(&f.link.Description, "description", "", "接入描述")
	c.Flags().StringVar(&f.mac, "expect-mac", "", "接管指定物理口时须匹配的 MAC")
	c.Flags().StringVar(&f.neighbor, "expect-neighbor", "", "接管指定物理口时须匹配的邻居名称")
	for _, flag := range []string{"profile", "mtu", "edge", "switch", "port", "member", "link", "server", "plane", "mode", "vlans", "native-vlan", "port-channel", "description", "expect-mac", "expect-neighbor"} {
		c.MarkFlagsMutuallyExclusive("file", flag)
	}
	for _, flag := range []string{"file", "port", "member", "vlans", "native-vlan", "expect-mac", "expect-neighbor", "extend-networks"} {
		c.MarkFlagsMutuallyExclusive("network", flag)
	}
	c.MarkFlagsMutuallyExclusive("switch", "member")
	c.MarkFlagsMutuallyExclusive("port", "member")
	return c
}

func (f *assignFlags) sheet() (provision.AssignmentSheet, error) {
	if f.file != "" {
		return readAssignmentFile(f.file)
	}
	link := f.link
	if f.scope.Network != "" {
		return provision.AssignmentSheet{Links: []provision.AccessLink{link}}, nil
	}
	if len(f.members) == 0 {
		if f.sw == "" || f.port == "" {
			return provision.AssignmentSheet{}, exit(ExitError, "请指定 --switch 和 --port、--member 或 --file")
		}
		link.Kind = "port"
		link.Members = []provision.AccessMember{{Switch: f.sw, Port: f.port, ExpectedMAC: f.mac, ExpectedNeighbor: f.neighbor}}
	} else {
		if f.mac != "" || f.neighbor != "" {
			return provision.AssignmentSheet{}, exit(ExitError, "聚合接管请在 --file 的成员行逐口指定预期身份")
		}
		link.Kind = "port-channel"
		first := ""
		for _, member := range f.members {
			sw, port, ok := strings.Cut(member, ":")
			if !ok || sw == "" || port == "" {
				return provision.AssignmentSheet{}, exit(ExitError, "--member %q 应为 交换机:端口", member)
			}
			if first == "" {
				first = sw
			} else if sw != first {
				link.Kind = "vpc"
			}
			link.Members = append(link.Members, provision.AccessMember{Switch: sw, Port: port})
		}
	}
	return provision.AssignmentSheet{Links: []provision.AccessLink{link}}, nil
}

func (f *assignFlags) runAssign(cmd *cobra.Command, e env) error {
	if err := f.validateMode(cmd, e); err != nil {
		return err
	}
	if err := f.validateScope(cmd); err != nil {
		return err
	}
	if cmd.Flags().Changed("edge") {
		f.link.Edge = new(f.edge)
	}
	if !cmd.Flags().Changed("mode") && f.link.Profile != "" {
		f.link.Mode = ""
	}
	sheet, err := f.sheet()
	sheet.ExtendNetworks = f.extend
	if err != nil {
		return err
	}
	var k review.SaveKey
	if f.save {
		if (f.scope.Network != "" || autoPorts(sheet)) && (!cmd.Flags().Changed("snapshot") || !snapshotDigest(f.snapshot).Valid()) {
			return ncli.WithIssue(exit(ExitError, "自动选口保存须用 --snapshot 固定预览回执中的快照 ID"), "snapshot", "required")
		}
		var replayed bool
		k, replayed, err = f.submission(cmd, e, &sheet)
		if replayed || err != nil {
			return err
		}
	}
	return f.planAssignment(cmd, e, k, sheet)
}

func (f *assignFlags) planAssignment(cmd *cobra.Command, e env, k review.SaveKey, sheet provision.AssignmentSheet) error {
	ctx := cmd.Context()
	file, err := f.readIntent(cmd)
	if err != nil {
		return err
	}
	receipt := review.ProvisionReceipt{Revision: file.revision}
	result := assignmentReport{ProvisionReceipt: receipt, Snapshot: string(snapshotDigest(f.snapshot)), DryRun: !f.save}
	if f.snapshot == "" {
		if f.scope.Network != "" {
			rec, _ := f.scope.Recommend(file.model, nil, f.link)
			result.Recommendation = &rec
			return refuseRecommendation(cmd, e, result)
		}
		return exit(ExitIncomplete, "请用 --snapshot 指定运行快照。如需补采，请先取得授权，补齐目标设备的端口、MAC 和聚合证据后重新预览")
	}
	fleet, err := inventory.LoadSnapshot(ctx, f.snapshot, file.model, inventory.LoadOptions{Set: e.sets[f.snapshot], Dimensions: inventory.AssignmentDimensions()})
	if err != nil {
		return exit(ExitIncomplete, "读取目标运行快照：%v", err)
	}
	now := time.Now()
	record, err := f.record.record(e, now)
	if err != nil {
		return err
	}
	if err := bindFleet(ctx, e, fleet, e.sets[f.snapshot]); err != nil {
		return err
	}
	requested := sheet
	if f.scope.Network != "" {
		rec, chosen := f.scope.Recommend(file.model, provision.NewObservation(fleet.Switches), f.link)
		result.Recommendation = &rec
		if len(chosen.Links) == 0 {
			return refuseRecommendation(cmd, e, result)
		}
		sheet = chosen
	}
	out, err := review.PrepareAssignment(ctx, fleet, snapshotDigest(f.snapshot), sheet, record, now)
	if err != nil {
		if errors.Is(err, fabric.ErrInvalid) {
			return exit(ExitError, "申请无效：%v", err)
		}
		return exit(ExitIncomplete, "端口分配未完成：%v", err)
	}
	receipt, err = f.checkPreview(cmd, e, file, record, &requested, out)
	if err != nil {
		return err
	}
	if f.save {
		receipt, err = f.saveConfirmed(cmd, e, k, file, out)
		if err != nil || receipt.Replayed {
			return err
		}
	}
	receipt.Indexed = receipt.PlanID != ""
	result.ProvisionReceipt, result.Handoff = receipt, provisionHandoff(cmd, out, receipt)
	result.Wiring, result.Extensions = out.Result.Wiring, out.Result.Extensions
	result.Commands, result.PlanPath = map[string]string{}, receipt.Path
	for _, it := range out.Bundle.Items {
		result.Commands[it.Member.Name] = it.Review
	}
	if jsonRequested(cmd) {
		return writeJSON(cmd, result)
	}
	return printAssignment(cmd, e.stdout, result, out.Bundle)
}

type assignmentReport struct {
	review.ProvisionReceipt
	DryRun         bool                      `json:"dry_run"`
	Handoff        planHandoffInfo           `json:"handoff"`
	Recommendation *provision.Recommendation `json:"recommendation,omitempty"`
	Extensions     []provision.Placement     `json:"extensions,omitempty"`
	Wiring         []provision.AccessLink    `json:"wiring"`
	Commands       map[string]string         `json:"commands"`
	Snapshot       string                    `json:"snapshot"`
	PlanPath       string                    `json:"plan_path,omitempty"`
}

func printAssignment(cmd *cobra.Command, w io.Writer, result assignmentReport, b *review.Bundle) error {
	var s strings.Builder
	if result.Recommendation != nil {
		printRecommendation(&s, result.Recommendation)
	}
	fmt.Fprintf(&s, "布线清单（运行快照 %s）\n", result.Snapshot)
	for _, n := range result.Extensions {
		fmt.Fprintf(&s, "扩展 %s VLAN %s / VNI %s\n", n.Switch, n.VLAN, n.VNI)
	}
	for _, link := range result.Wiring {
		fmt.Fprintf(&s, "%s %s %s  %s %s  VLAN %s", link.Server, link.ID, link.Plane, link.Kind, link.Mode, link.VLANs)
		if link.PortChannel != 0 {
			fmt.Fprintf(&s, "  Po%d", link.PortChannel)
		}
		s.WriteByte('\n')
		for _, member := range link.Members {
			fmt.Fprintf(&s, "  %s → %s %s\n", member.NIC, member.Switch, member.Port)
		}
	}
	for _, item := range b.Items {
		fmt.Fprintf(&s, "\n%s\n%s\n", item.Member.Name, item.Review)
	}
	if result.PlanPath != "" {
		fmt.Fprintf(&s, "意图已保存，计划 %s\n", result.PlanPath)
	} else if result.Saved {
		s.WriteString("意图已保存。\n")
	}
	if _, err := io.WriteString(w, s.String()); err != nil {
		return err
	}
	if result.Saved {
		return printProvisionHandoff(w, result.Handoff)
	}
	return printSaveHint(cmd, w, result.ProvisionReceipt, result.Snapshot, result.Handoff)
}
