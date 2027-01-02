package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/term"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/bootstrap"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/provision"
)

func newTemplate(e env) *cobra.Command {
	var snapshot, intent, output string
	var refs, styles []string
	var list bool
	c := &cobra.Command{
		Use: "template", Short: "从配置备份提取服务器端口样式，生成可填写的 YAML 或 Excel",
		Args:    cobra.NoArgs,
		Example: "  fabric template --list\n  fabric template --reference LEAF01:Po20 -o servers.xlsx\n  fabric template --style STYLE -o servers.yaml",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if list && (len(refs)+len(styles) != 0 || cmd.Flags().Changed("output")) {
				return exit(ExitError, "--list 只列出样式；生成文件请指定 --reference 或 --style")
			}
			var in *fabric.Intent
			var err error
			if intent != "" {
				in, err = bootstrap.ReadIntent(cmd.Context(), intent)
				if err != nil {
					return exit(ExitError, "意图文件：%s", err)
				}
			}
			fleet, err := inventory.LoadSnapshot(cmd.Context(), snapshot, in, inventory.LoadOptions{Set: e.sets[snapshot], Dimensions: inventory.ConfigOnly()})
			if err != nil {
				return exit(ExitIncomplete, "读取备份：%s", err)
			}
			cat, err := provision.DiscoverPortStyles(in, fleet.Switches)
			if err != nil {
				return exit(ExitIncomplete, "%s", err)
			}
			if list {
				return listTemplates(cmd, e, cat)
			}
			if len(refs)+len(styles) == 0 {
				available := cat.Styles()
				if len(available) != 1 {
					return exit(ExitError, "发现 %d 种样式；使用 --list 查看，再用 --reference 或 --style 选择", len(available))
				}
				styles = []string{available[0].ID}
			}
			sheet, err := cat.Select(refs, styles)
			if err != nil {
				return exit(ExitIncomplete, "%s", err)
			}
			body, err := encodeAssignmentFile(output, sheet)
			if err != nil {
				return exit(ExitError, "%s", err)
			}
			return writeOutputReceipt(cmd, output, body, map[string]any{"template": sheet})
		},
	}
	c.Flags().StringVar(&snapshot, "snapshot", "", "所选环境中的配置备份快照 ID")
	c.Flags().StringVar(&intent, "intent", "", "现有意图，识别 fabric 上联和 vPC 配对")
	c.Flags().StringArrayVar(&refs, "reference", nil, "参考交换机:接口，可重复")
	c.Flags().StringArrayVar(&styles, "style", nil, "选择 --list 列出的样式 ID，可重复")
	c.Flags().BoolVar(&list, "list", false, "列出备份中的样式、首个样板、样本数及差异")
	c.Flags().StringVarP(&output, "output", "o", "-", "填空模板 .yaml 或 .xlsx，默认为 YAML 标准输出")
	_ = c.MarkFlagRequired("snapshot")
	return c
}

func listTemplates(cmd *cobra.Command, e env, cat *provision.PortCatalog) error {
	styles := cat.Styles()
	if jsonRequested(cmd) {
		return writeJSON(cmd, styles)
	}
	for _, s := range styles {
		l := s.Settings
		vlans := l.VLANs
		if l.AllVLANs {
			vlans = "all（需确认）"
		}
		if _, err := fmt.Fprintf(e.stdout, "%s  %s  %s  VLAN=%s native=%d MTU=%d STP=%q 成员STP=%q 聚合=%q 成员数=%d 样本=%d  参考=%s\n",
			s.ID, l.Kind, l.Mode, vlans, l.NativeVLAN, l.MTU, l.STP, l.MemberSTP, l.ChannelMode, len(l.Members), s.Samples, term.SingleLine(s.Example)); err != nil {
			return err
		}
		for _, issue := range l.Issues {
			if _, err := fmt.Fprintf(e.stdout, "  待处理 %s\n", term.SingleLine(issue)); err != nil {
				return err
			}
		}
	}
	return nil
}

func encodeAssignmentFile(path string, sheet provision.AssignmentSheet) ([]byte, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".xlsx":
		return encodeAssignmentBook(sheet)
	case ".yaml", ".yml":
		return encodeAssignmentYAML(sheet)
	default:
		if path == "-" {
			return encodeAssignmentYAML(sheet)
		}
		return nil, fmt.Errorf("端口模板扩展名应为 .yaml、.yml 或 .xlsx")
	}
}
