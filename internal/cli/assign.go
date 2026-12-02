package cli

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/store/disk"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/provision"
)

type assignFlags struct {
	changeFlags
	file, sw, port, mac, neighbor string
	members                       []string
	link                          provision.AccessLink
	save                          bool
}

func newAssign(e env) *cobra.Command {
	var f assignFlags
	c := &cobra.Command{
		Use: "assign", Short: "预览服务器接线和端口配置，--save 登记分配并生成本地计划",
		Example: "  fabric assign --switch LEAF01 --port Eth1/10 --vlans 100\n" +
			"  fabric assign --member LEAF01:Eth1/10,LEAF02:Eth1/10 --mode trunk --vlans 100,200\n" +
			"  fabric assign --file servers.xlsx --save",
		RunE: func(cmd *cobra.Command, _ []string) error { return f.runAssign(cmd, e) },
	}
	f.bindInputs(c)
	c.Flags().Lookup("intent").Usage = "意图文件；--save 时更新并保留 .bak"
	c.Flags().StringVar(&f.file, "file", "", "已填写的 YAML 或 Excel 文件")
	c.Flags().BoolVar(&f.save, "save", false, "保存本地意图和计划；设备下发使用 change --apply")
	c.Flags().StringVar(&f.sw, "switch", "", "普通物理口的交换机")
	c.Flags().StringVar(&f.port, "port", "", "物理接口名，auto 表示推荐空闲口")
	c.Flags().StringSliceVar(&f.members, "member", nil, "聚合成员 交换机:端口，可重复或用逗号分隔，端口可填 auto")
	c.Flags().StringVar(&f.link.ID, "link", "link-1", "服务器内唯一的接线组名称")
	c.Flags().StringVar(&f.link.Server, "server", "", "服务器名称")
	c.Flags().StringVar(&f.link.Plane, "plane", "", "接入平面")
	c.Flags().StringVar(&f.link.Mode, "mode", "access", "access 或 trunk")
	c.Flags().StringVar(&f.link.VLANs, "vlans", "", "已就绪的 VLAN，如 100 或 100,200-205")
	c.Flags().IntVar(&f.link.NativeVLAN, "native-vlan", 0, "trunk 的 native VLAN")
	c.Flags().IntVar(&f.link.PortChannel, "port-channel", 0, "聚合编号，省略则自动分配")
	c.Flags().StringVar(&f.link.Description, "description", "", "接入描述")
	c.Flags().StringVar(&f.mac, "expect-mac", "", "接管指定物理口时须匹配的 MAC")
	c.Flags().StringVar(&f.neighbor, "expect-neighbor", "", "接管指定物理口时须匹配的邻居名称")
	for _, flag := range []string{"switch", "port", "member", "link", "server", "plane", "mode", "vlans", "native-vlan", "port-channel", "description", "expect-mac", "expect-neighbor"} {
		c.MarkFlagsMutuallyExclusive("file", flag)
	}
	c.MarkFlagsRequiredTogether("switch", "port")
	c.MarkFlagsMutuallyExclusive("switch", "member")
	return c
}

func (f *assignFlags) sheet() (provision.AssignmentSheet, error) {
	if f.file != "" {
		return readAssignmentFile(f.file)
	}
	link := f.link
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
	sheet, err := f.sheet()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	intentPath, err := filepath.EvalSymlinks(f.intent)
	if err != nil {
		return exit(ExitError, "意图文件：%v", err)
	}
	original, _, err := disk.ReadFile(ctx, intentPath, 16<<20)
	if err != nil {
		return exit(ExitError, "意图文件：%v", err)
	}
	in, err := fabric.DecodeIntent(original)
	if err != nil {
		return err
	}
	if f.snapshot == "" {
		return exit(ExitIncomplete, "缺少目标运行快照，请先运行 fabric collect")
	}
	fleet, err := workflow.LoadSnapshot(ctx, f.snapshot, in, workflow.LoadOptions{Set: e.sets[f.snapshot], Dimensions: workflow.AssignmentDimensions()})
	if err != nil {
		return exit(ExitIncomplete, "读取目标运行快照：%v", err)
	}
	now := time.Now()
	record, err := f.record.record(e, now)
	if err != nil {
		return err
	}
	out, err := workflow.PrepareAssignment(ctx, fleet, snapshotDigest(f.snapshot), sheet, record, now)
	if err != nil {
		if errors.Is(err, fabric.ErrInvalid) {
			return exit(ExitError, "申请无效：%v", err)
		}
		return exit(ExitIncomplete, "端口分配未完成：%v", err)
	}
	path := ""
	if f.save {
		path, err = workflow.SaveAssignment(ctx, intentPath, f.output, original, out)
		if err != nil {
			return exit(ExitIncomplete, "保存分配：%v", err)
		}
	}
	result := assignmentReport{Saved: f.save, Wiring: out.Result.Wiring, Commands: map[string]string{}, PlanPath: path, Snapshot: string(snapshotDigest(f.snapshot))}
	for _, it := range out.Bundle.Items {
		result.Commands[it.Member.Name] = it.Review
	}
	if path != "" {
		result.PlanID = out.Bundle.ID
	}
	if jsonRequested(cmd) {
		return writeJSON(cmd, result)
	}
	return printAssignment(e.stdout, result, out.Bundle, cmd.Flags().Changed("output"))
}

type assignmentReport struct {
	Saved    bool                   `json:"saved"`
	Wiring   []provision.AccessLink `json:"wiring"`
	Commands map[string]string      `json:"commands"`
	Snapshot string                 `json:"snapshot"`
	PlanPath string                 `json:"plan_path,omitempty"`
	PlanID   string                 `json:"plan_id,omitempty"`
}

func printAssignment(w io.Writer, result assignmentReport, b *workflow.Bundle, customRoot bool) error {
	var s strings.Builder
	fmt.Fprintf(&s, "布线清单（运行快照 %s）\n", result.Snapshot)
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
		if len(b.Items) > 0 {
			fmt.Fprintf(&s, "fabric change --apply %s --confirm %s", result.PlanID, result.PlanID)
			if customRoot {
				fmt.Fprintf(&s, " --plans %s", quotePath(filepath.Dir(result.PlanPath)))
			}
			s.WriteByte('\n')
		}
	} else if result.Saved {
		s.WriteString("意图已保存。设备配置已满足申请，无需下发。\n")
	} else {
		s.WriteString("预览完成。使用 --save 保存本地分配和计划。\n")
	}
	_, err := io.WriteString(w, s.String())
	return err
}

// quotePath renders one literal POSIX shell argument in a copyable command.
func quotePath(path string) string { return "'" + strings.ReplaceAll(path, "'", "'\\''") + "'" }
