package cli

import (
	"bytes"
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/xuri/excelize/v2"

	"github.com/gatework/fabric/internal/provision"
)

const (
	linksTab      = "接入"
	membersTab    = "成员"
	bookRowsLimit = 10000
)

var linkHeadings = []string{"接线组", "服务器", "平面", "接入方式", "模式", "VLAN", "Native VLAN", "MTU", "STP", "成员 STP", "聚合模式", "端口描述", "聚合号", "全 VLAN", "确认全 VLAN", "待处理差异", "端口模板", "边缘端口"}
var memberHeadings = []string{"接线组", "目标交换机", "物理端口", "服务器网卡", "预期 MAC", "预期邻居", "成员口描述", "所属服务器"}

func encodeAssignmentBook(sheet provision.AssignmentSheet) ([]byte, error) {
	book := excelize.NewFile()
	defer func() { _ = book.Close() }()
	if err := book.SetSheetName("Sheet1", linksTab); err != nil {
		return nil, fmt.Errorf("创建接入表：%w", err)
	}
	if _, err := book.NewSheet(membersTab); err != nil {
		return nil, fmt.Errorf("创建成员表：%w", err)
	}
	links := [][]string{linkHeadings}
	members := [][]string{memberHeadings}
	for _, l := range sheet.Links {
		edge := ""
		if l.Edge != nil {
			edge = strconv.FormatBool(*l.Edge)
		}
		links = append(links, []string{l.ID, l.Server, l.Plane, l.Kind, l.Mode, l.VLANs, optionalNumber(l.NativeVLAN), optionalNumber(l.MTU), l.STP, l.MemberSTP, l.ChannelMode,
			l.Description, optionalNumber(l.PortChannel), strconv.FormatBool(l.AllVLANs), strconv.FormatBool(l.ConfirmAll), strings.Join(l.Issues, "\n"), l.Profile, edge})
		for _, m := range l.Members {
			members = append(members, []string{l.ID, m.Switch, m.Port, m.NIC, m.ExpectedMAC, m.ExpectedNeighbor, m.Description, l.Server})
		}
	}
	header, err := book.NewStyle(&excelize.Style{Font: &excelize.Font{Bold: true, Color: "FFFFFF"}, Fill: excelize.Fill{Type: "pattern", Color: []string{"24546C"}, Pattern: 1}})
	if err != nil {
		return nil, fmt.Errorf("创建表头样式：%w", err)
	}
	if err := writeAssignmentTab(book, linksTab, links, header); err != nil {
		return nil, err
	}
	if err := writeAssignmentTab(book, membersTab, members, header); err != nil {
		return nil, err
	}
	if err := addAssignmentNotes(book); err != nil {
		return nil, err
	}
	buf, err := book.WriteToBuffer()
	if err != nil {
		return nil, fmt.Errorf("生成 Excel 申请：%w", err)
	}
	return buf.Bytes(), nil
}

func addAssignmentNotes(book *excelize.File) error {
	for _, hint := range []struct{ tab, cell, text string }{
		{linksTab, "A1", "每台服务器内的接线组标识须唯一。不同服务器使用同名接线组时，请在成员表填写所属服务器。"},
		{linksTab, "C1", "单个平面填写名称。共用链路时按 VLAN 填写，例如 业务=100;管理=201-202。"},
		{linksTab, "O1", "全 VLAN 的 trunk 须明确填写 true；也可改为有限 VLAN 列表。"},
		{linksTab, "P1", "这些属性无法按样板复制。请改选样板，或明确重新定义本行设置后清除对应问题。"},
		{membersTab, "B1", "填写布线目标设备。双机聚合两侧分别填写实际交换机名。"},
		{membersTab, "H1", "接线组名称全表唯一时可省略；不同服务器使用同名组时请填写服务器名称。"},
		{membersTab, "C1", "填写实际物理接口或 auto。接管已连接端口时按本行填写预期 MAC 或邻居。"},
	} {
		err := book.AddComment(hint.tab, excelize.Comment{Cell: hint.cell, Author: "fabric", Text: hint.text})
		if err != nil {
			return fmt.Errorf("设置 %s %s 填写说明：%w", hint.tab, hint.cell, err)
		}
	}
	return nil
}

func optionalNumber(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func writeAssignmentTab(book *excelize.File, tab string, rows [][]string, header int) error {
	for i, row := range rows {
		if err := book.SetSheetRow(tab, fmt.Sprintf("A%d", i+1), &row); err != nil {
			return fmt.Errorf("%s 第 %d 行：%w", tab, i+1, err)
		}
	}
	last, err := excelize.ColumnNumberToName(len(rows[0]))
	if err != nil {
		return fmt.Errorf("设置 %s 列数：%w", tab, err)
	}
	if err := book.SetCellStyle(tab, "A1", last+"1", header); err != nil {
		return fmt.Errorf("设置 %s 表头：%w", tab, err)
	}
	if err := book.SetColWidth(tab, "A", last, 18); err != nil {
		return fmt.Errorf("设置 %s 列宽：%w", tab, err)
	}
	if err := book.SetPanes(tab, &excelize.Panes{Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft"}); err != nil {
		return fmt.Errorf("冻结 %s 表头：%w", tab, err)
	}
	return nil
}

func decodeAssignmentBook(raw []byte) (provision.AssignmentSheet, error) {
	var sheet provision.AssignmentSheet
	// Bound the entire workbook and keep individual sheets and shared strings
	// in memory. A lower XML threshold spills the user's input to system temp.
	const maxUnzipped = 64 << 20
	book, err := excelize.OpenReader(bytes.NewReader(raw), excelize.Options{
		RawCellValue: true, UnzipSizeLimit: maxUnzipped, UnzipXMLSizeLimit: maxUnzipped,
	})
	if err != nil {
		return sheet, fmt.Errorf("读取 Excel 申请：%w", err)
	}
	defer func() { _ = book.Close() }()
	pages := book.GetSheetList()
	if len(pages) != 2 || !slices.Contains(pages, linksTab) || !slices.Contains(pages, membersTab) {
		return sheet, fmt.Errorf("工作簿须包含“接入”和“成员”两张工作表")
	}
	if err := readAssignmentTab(book, linksTab, linkHeadings, func(source string, r []string) error {
		l, err := excelLink(source, r)
		if err != nil {
			return err
		}
		sheet.Links = append(sheet.Links, l)
		return nil
	}); err != nil {
		return sheet, err
	}
	index, err := indexAssignmentLinks(sheet)
	if err != nil {
		return sheet, err
	}
	err = readAssignmentTab(book, membersTab, memberHeadings, func(source string, r []string) error {
		i, ok := index.byServer[[2]string{r[7], r[0]}]
		if r[7] == "" {
			i, ok = index.byID[r[0]]
			if ok && i < 0 {
				return fmt.Errorf("%s：接线组 %q 在多台服务器上同名，请填写所属服务器", source, r[0])
			}
		}
		if !ok {
			return fmt.Errorf("%s：接入表中没有匹配的服务器和接线组 %q %q", source, r[7], r[0])
		}
		m := provision.AccessMember{Source: source, Switch: r[1], Port: r[2], NIC: r[3], ExpectedMAC: r[4], ExpectedNeighbor: r[5], Description: r[6]}
		sheet.Links[i].Members = append(sheet.Links[i].Members, m)
		return nil
	})
	return sheet, err
}

func excelLink(source string, r []string) (provision.AccessLink, error) {
	l := provision.AccessLink{Source: source, ID: r[0], Server: r[1], Plane: r[2], Kind: r[3], Mode: r[4], VLANs: r[5],
		STP: r[8], MemberSTP: r[9], ChannelMode: r[10], Description: r[11], Profile: r[16]}
	if r[17] != "" {
		edge, err := strconv.ParseBool(r[17])
		if err != nil {
			return l, fmt.Errorf("%s: invalid edge value", source)
		}
		l.Edge = new(edge)
	}
	for _, f := range []struct {
		col   int
		value *int
	}{{6, &l.NativeVLAN}, {7, &l.MTU}, {12, &l.PortChannel}} {
		n, err := strconv.Atoi(cmp.Or(r[f.col], "0"))
		if err != nil || n < 0 {
			return l, fmt.Errorf("%s %s：须填写非负整数", source, linkHeadings[f.col])
		}
		*f.value = n
	}
	for _, f := range []struct {
		col   int
		value *bool
	}{{13, &l.AllVLANs}, {14, &l.ConfirmAll}} {
		b, err := strconv.ParseBool(cmp.Or(r[f.col], "false"))
		if err != nil {
			return l, fmt.Errorf("%s %s：须填写 true 或 false", source, linkHeadings[f.col])
		}
		*f.value = b
	}
	if r[15] != "" {
		l.Issues = strings.Split(r[15], "\n")
	}
	return l, nil
}

func readAssignmentTab(book *excelize.File, tab string, headers []string, read func(string, []string) error) error {
	rows, err := book.Rows(tab)
	if err != nil {
		return fmt.Errorf("读取 %s：%w", tab, err)
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		n++
		if n > bookRowsLimit {
			return fmt.Errorf("%s 超过 %d 行", tab, bookRowsLimit)
		}
		cells, err := rows.Columns()
		if err != nil {
			return fmt.Errorf("读取 %s 第 %d 行：%w", tab, n, err)
		}
		if n == 1 {
			if !slices.Equal(cells, headers) {
				return fmt.Errorf("%s 第 1 行表头与模板不符", tab)
			}
			continue
		}
		if len(cells) > len(headers) {
			return fmt.Errorf("%s 第 %d 行包含未定义列", tab, n)
		}
		if err := checkSheetLiterals(book, tab, n, len(headers)); err != nil {
			return err
		}
		if !slices.ContainsFunc(cells, func(v string) bool { return strings.TrimSpace(v) != "" }) {
			continue
		}
		row := make([]string, len(headers))
		copy(row, cells)
		if err := read(fmt.Sprintf("%s 第 %d 行", tab, n), row); err != nil {
			return err
		}
	}
	if err := rows.Error(); err != nil {
		return fmt.Errorf("读取 %s：%w", tab, err)
	}
	if n == 0 {
		return fmt.Errorf("%s 缺少表头", tab)
	}
	return nil
}

func checkSheetLiterals(book *excelize.File, tab string, row, width int) error {
	for col := 1; col <= width; col++ {
		cell, err := excelize.CoordinatesToCellName(col, row)
		if err != nil {
			return fmt.Errorf("读取 %s 第 %d 行：%w", tab, row, err)
		}
		formula, err := book.GetCellFormula(tab, cell)
		if err != nil {
			return fmt.Errorf("%s %s：%w", tab, cell, err)
		}
		if formula != "" {
			return fmt.Errorf("%s %s：申请单元格须填写值，不能使用公式", tab, cell)
		}
	}
	return nil
}
