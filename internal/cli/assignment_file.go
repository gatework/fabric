package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/fabric/internal/provision"
)

const assignmentFileLimit = 16 << 20

func readAssignmentFile(path string) (provision.AssignmentSheet, error) {
	f, err := os.Open(path)
	if err != nil {
		return provision.AssignmentSheet{}, fmt.Errorf("读取申请文件：%w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, assignmentFileLimit+1))
	if err != nil {
		return provision.AssignmentSheet{}, fmt.Errorf("读取申请文件：%w", err)
	}
	if len(raw) > assignmentFileLimit {
		return provision.AssignmentSheet{}, fmt.Errorf("申请文件超过 %d MiB", assignmentFileLimit>>20)
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".xlsx":
		return decodeAssignmentBook(raw)
	case ".yaml", ".yml":
		return decodeAssignmentYAML(raw)
	default:
		return provision.AssignmentSheet{}, fmt.Errorf("申请文件应为 .xlsx、.yaml 或 .yml")
	}
}

func decodeAssignmentYAML(raw []byte) (provision.AssignmentSheet, error) {
	var sheet provision.AssignmentSheet
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if err := d.Decode(&sheet); err != nil {
		return sheet, fmt.Errorf("读取 YAML 接线：%w", err)
	}
	var extra yaml.Node
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		return sheet, fmt.Errorf("申请必须是单个 YAML 文档")
	}
	_, err := indexAssignmentLinks(sheet)
	return sheet, err
}

func encodeAssignmentYAML(sheet provision.AssignmentSheet) ([]byte, error) {
	var doc yaml.Node
	if err := doc.Encode(sheet); err != nil {
		return nil, fmt.Errorf("生成 YAML：%w", err)
	}
	doc.HeadComment = "按实际接线填写。共享平面示例：业务=100;管理=201-202。交换机填写真实名称，端口填写布线端口或 auto。\n参考配置只提供样式。目标描述、网卡和服务器名由操作人填写。\nissues 列出无法复制的属性；请改选样板，或明确重新定义这组接线后清除对应问题。"
	links := yamlValue(&doc, "links")
	if links != nil {
		for _, link := range links.Content {
			addBlankYAML(link, "server", "plane", "description")
			if all := yamlValue(link, "all_vlans"); all != nil && all.Value == "true" && yamlValue(link, "confirm_all") == nil {
				link.Content = append(link.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "confirm_all"},
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "false", LineComment: "明确允许全部 VLAN 后改为 true"})
			}
			if members := yamlValue(link, "members"); members != nil {
				for _, member := range members.Content {
					addBlankYAML(member, "switch", "port", "nic", "description")
				}
			}
		}
	}
	b, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, fmt.Errorf("生成 YAML：%w", err)
	}
	return b, nil
}

func yamlValue(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func addBlankYAML(n *yaml.Node, keys ...string) {
	for _, key := range keys {
		if yamlValue(n, key) == nil {
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle})
		}
	}
}

type assignmentLinkIndex struct {
	byID     map[string]int
	byServer map[[2]string]int
}

func indexAssignmentLinks(sheet provision.AssignmentSheet) (assignmentLinkIndex, error) {
	x := assignmentLinkIndex{byID: map[string]int{}, byServer: map[[2]string]int{}}
	for i, l := range sheet.Links {
		key := [2]string{l.Server, l.ID}
		if _, found := x.byServer[key]; found || l.ID == "" {
			loc := l.Source
			if loc == "" {
				loc = fmt.Sprintf("links[%d]", i+1)
			}
			return x, fmt.Errorf("%s：服务器 %q 接线组标识为空或重复 %q", loc, l.Server, l.ID)
		}
		x.byServer[key] = i
		if _, exists := x.byID[l.ID]; exists {
			x.byID[l.ID] = -1
		} else {
			x.byID[l.ID] = i
		}
	}
	return x, nil
}
