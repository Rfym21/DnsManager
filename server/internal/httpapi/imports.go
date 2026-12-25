package httpapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/shakinm/xlsReader/cfb"
	"github.com/shakinm/xlsReader/xls"
	"github.com/xuri/excelize/v2"
)

const importMaxBytes = 2 << 20
const importMaxRows = 5000
const importMaxColumns = 64

type importNotice struct {
	Row     int    `json:"row"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type importItem struct {
	dns.Record
	SourceRow        int    `json:"source_row"`
	LineName         string `json:"line_name"`
	LineFallback     bool   `json:"line_fallback"`
	Valid            bool   `json:"valid"`
	rrset, rrsetSize string
	proxySpecified   bool
	lineSpecified    bool
}
type importPreview struct {
	Items    []importItem   `json:"items"`
	Issues   []importNotice `json:"issues"`
	Warnings []importNotice `json:"warnings"`
	Source   map[string]any `json:"source"`
}

// recordImportPreview only reads provider capabilities. A separate batch request
// must authorize every domain again before any external record change is queued.
func (a *API) recordImportPreview(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, importMaxBytes+(64<<10))
	if err := r.ParseMultipartForm(importMaxBytes); err != nil {
		a.fail(w, r, 400, "invalid_import", "请选择不超过 2MB 的 Excel 文件")
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	id := r.FormValue("domain_id")
	if id == "" {
		a.fail(w, r, 400, "invalid_import", "请先选择一个管理域名")
		return
	}
	access, ok := a.authorizeRecords(w, r, id, "dns:read")
	if !ok {
		return
	}
	domain, err := a.Store.Domain(r.Context(), id)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	account, err := a.Store.Account(r.Context(), domain.AccountID)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	provider, err := a.DNSFactory(account.Provider, account.Config, domain.ProviderDomainID, domain.ASCIIName)
	if err != nil {
		a.providerError(w, r, err)
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		a.fail(w, r, 400, "invalid_import", "缺少 Excel 文件")
		return
	}
	defer file.Close()
	ext := strings.ToLower(filepath.Ext(header.Filename))
	if ext != ".xlsx" && ext != ".xls" {
		a.fail(w, r, 400, "invalid_import", "仅支持 .xls 和 .xlsx 文件")
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, importMaxBytes+1))
	if err != nil || len(data) == 0 || len(data) > importMaxBytes {
		a.fail(w, r, 400, "invalid_import", "Excel 文件为空或超过 2MB")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	rows, sheet, err := readImportWorkbook(ctx, data, ext)
	if err != nil {
		a.fail(w, r, 400, "invalid_import", err.Error())
		return
	}
	lines, err := provider.Lines(ctx)
	if err != nil {
		a.providerError(w, r, err)
		return
	}
	minTTL, err := provider.MinTTL(ctx)
	if err != nil {
		a.providerError(w, r, err)
		return
	}
	target := provider.Descriptor()
	preview, err := normalizeImportRows(rows, lines, minTTL, domain.ASCIIName, target.Capabilities)
	if err != nil {
		a.fail(w, r, 400, "invalid_import", err.Error())
		return
	}
	preview.prepareForProvider(target, lines)
	if access.Restricted {
		for _, row := range preview.Items {
			if row.Valid && !access.Allows(row.Name, row.Type, "create") {
				a.fail(w, r, 403, "forbidden", "导入文件含超出授权范围的记录")
				return
			}
		}
	}
	preview.Source = map[string]any{"filename": filepath.Base(header.Filename), "sheet": sheet, "domain_id": domain.ID, "domain_name": domain.Name, "rows": len(rows) - 1, "max_rows": importMaxRows}
	send(w, 200, preview)
}

// Legacy BIFF libraries are protected by a byte/read budget and panic recovery.
// No formula, macro, hyperlink, or external workbook reference is executed.
func readImportWorkbook(ctx context.Context, data []byte, ext string) (rows [][]string, sheet string, err error) {
	defer func() {
		if recover() != nil {
			rows, sheet, err = nil, "", errors.New("Excel 格式损坏，请重新导出")
		}
	}()
	if ext == ".xlsx" {
		book, e := excelize.OpenReader(bytes.NewReader(data), excelize.Options{UnzipSizeLimit: 20 << 20, UnzipXMLSizeLimit: 5 << 20})
		if e != nil {
			return nil, "", errors.New("无法读取 XLSX 文件，请检查文件格式")
		}
		defer book.Close()
		names := book.GetSheetList()
		if len(names) == 0 {
			return nil, "", errors.New("Excel 没有工作表")
		}
		sheet = names[0]
		iter, e := book.Rows(sheet)
		if e != nil {
			return nil, "", errors.New("无法读取首个工作表")
		}
		defer iter.Close()
		for iter.Next() {
			if e := ctx.Err(); e != nil {
				return nil, "", e
			}
			if len(rows) > importMaxRows {
				return nil, "", errors.New("首个工作表最多 5000 条数据行")
			}
			cells, e := iter.Columns()
			if e != nil || len(cells) > importMaxColumns {
				return nil, "", errors.New("工作表读取失败或超过 64 列")
			}
			rows = append(rows, cells)
		}
		if iter.Error() != nil {
			return nil, "", errors.New("工作表数据损坏")
		}
	} else {
		reader := &importReadBudget{Reader: bytes.NewReader(data), ctx: ctx, remaining: 64 << 20}
		compound, e := cfb.OpenReader(reader)
		if e != nil {
			return nil, "", errors.New("无法读取 XLS 文件，请检查文件格式")
		}
		var workbook, root *cfb.Directory
		for _, dir := range compound.GetDirs() {
			if binary.LittleEndian.Uint64(dir.StreamSize[:]) > importMaxBytes {
				return nil, "", errors.New("XLS 数据流超过大小限制")
			}
			if dir.Name() == "Workbook" || dir.Name() == "Book" {
				workbook = dir
			}
			if dir.Name() == "Root Entry" {
				root = dir
			}
		}
		if workbook == nil || root == nil {
			return nil, "", errors.New("XLS 没有工作表数据")
		}
		stream, e := compound.OpenObject(workbook, root)
		if e != nil {
			return nil, "", errors.New("XLS 工作表数据损坏")
		}
		biff, e := io.ReadAll(io.LimitReader(stream, importMaxBytes+1))
		if e != nil || len(biff) > importMaxBytes {
			return nil, "", errors.New("XLS 数据超过大小限制")
		}
		// Reject malformed records and formulas rather than importing missing or
		// cached results as if they were literal DNS values.
		for offset := 0; offset+4 <= int(workbook.GetStreamSize()); {
			if offset+4 > len(biff) {
				return nil, "", errors.New("XLS 数据被截断")
			}
			kind, size := binary.LittleEndian.Uint16(biff[offset:]), int(binary.LittleEndian.Uint16(biff[offset+2:]))
			if offset+4+size > len(biff) {
				return nil, "", errors.New("XLS 数据被截断")
			}
			if kind == 0x06 {
				return nil, "", errors.New("XLS 包含公式，请先将公式粘贴为值后导入")
			}
			offset += 4 + size
		}
		reader = &importReadBudget{Reader: bytes.NewReader(data), ctx: ctx, remaining: 64 << 20}
		book, e := xls.OpenReader(reader)
		if e != nil || book.GetNumberSheets() == 0 {
			return nil, "", errors.New("XLS 没有可读取的工作表")
		}
		s, e := book.GetSheet(0)
		if e != nil || s.GetNumberRows() > importMaxRows+1 {
			return nil, "", errors.New("首个工作表最多 5000 条数据行")
		}
		sheet = s.GetName()
		for _, row := range s.GetRows() {
			if e := ctx.Err(); e != nil {
				return nil, "", e
			}
			cols := row.GetCols()
			if len(cols) > importMaxColumns {
				return nil, "", errors.New("工作表最多 64 列")
			}
			cells := make([]string, len(cols))
			for i, cell := range cols {
				cells[i] = cell.GetString()
			}
			rows = append(rows, cells)
		}
	}
	if len(rows) < 2 {
		return nil, "", errors.New("首个工作表没有可导入的数据")
	}
	return rows, sheet, nil
}

type importReadBudget struct {
	*bytes.Reader
	ctx       context.Context
	remaining int
}

func (r *importReadBudget) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) > r.remaining {
		return 0, errors.New("XLS 读取超过安全限制")
	}
	r.remaining -= len(p)
	return r.Reader.Read(p)
}

var importMXValue = regexp.MustCompile(`^(.*?)\s+\|\s+(\d+)$`)
var importCarrier = regexp.MustCompile(`中国(移动|联通|电信|教育网|广电|铁通|鹏博士|科技网)`)
var importRegion = regexp.MustCompile(`(东北|华东|华中|华南|西北|西南)地区`)

func importBool(raw string, proxy bool) (value, valid bool) {
	switch strings.ToLower(raw) {
	case "true", "1", "yes", "on", "enable", "enabled", "active", "是", "启用", "已启用", "开启", "正常":
		return true, true
	case "false", "0", "no", "off", "disable", "disabled", "paused", "否", "禁用", "停用", "暂停", "已停用", "已禁用", "已暂停", "关闭":
		return false, true
	case "proxied", "代理", "已代理":
		return true, proxy
	case "dns only", "仅dns", "仅解析", "未代理":
		return false, proxy
	}
	return false, false
}

func normalizeImportRows(rows [][]string, lines []dns.Line, minTTL int, zone string, caps dns.Capabilities) (importPreview, error) {
	p := importPreview{Items: []importItem{}, Issues: []importNotice{}, Warnings: []importNotice{}}
	columns := map[string]int{}
	aliases := map[string]string{
		"主机记录": "name", "主机名": "name", "name": "name", "记录类型": "type", "类型": "type", "type": "type",
		"线路类型": "line", "线路": "line", "linename": "line", "line": "line", "记录值": "value", "value": "value", "ttl": "ttl",
		"权重": "weight", "weight": "weight", "备注": "remark", "remark": "remark", "优先级": "priority", "mx": "priority", "priority": "priority",
		"启用": "enabled", "是否启用": "enabled", "状态": "enabled", "记录状态": "enabled", "status": "enabled", "enabled": "enabled",
		"代理": "proxied", "是否代理": "proxied", "代理状态": "proxied", "proxy": "proxied", "proxied": "proxied",
		"rrset": "rrset", "rrset_size": "rrset_size",
	}
	for i, header := range rows[0] {
		if key := aliases[strings.ToLower(strings.TrimSpace(header))]; key != "" {
			if _, duplicate := columns[key]; duplicate {
				return p, fmt.Errorf("重复字段：%s", header)
			}
			columns[key] = i
		}
	}
	for _, key := range []string{"name", "type", "value"} {
		if _, found := columns[key]; !found {
			return p, errors.New("首行须包含主机记录/Name、记录类型/Type、记录值/Value 字段")
		}
	}
	if minTTL < 1 {
		minTTL = 1
	}
	defaultLine := dns.Line{ID: "default", Name: "默认"}
	if len(lines) > 0 {
		defaultLine = lines[0]
	}
	byLine := map[string]dns.Line{}
	for _, line := range lines {
		byLine[line.ID] = line
		canonical := canonicalImportLine(line.Name)
		if _, exists := byLine[canonical]; !exists {
			byLine[canonical] = line
		}
		if canonical == "默认" {
			defaultLine = line
		}
	}
	for i, row := range rows[1:] {
		rowNum := i + 2
		rawColumn := func(key string) string {
			index, ok := columns[key]
			if !ok || index >= len(row) {
				return ""
			}
			return row[index]
		}
		column := func(key string) string { return strings.TrimSpace(rawColumn(key)) }
		name, kind, value := column("name"), strings.ToUpper(column("type")), column("value")
		if kind == "TXT" {
			value = rawColumn("value")
		}
		if name == "" && kind == "" && value == "" {
			continue
		}
		if (kind == "NS" || kind == "SOA") && (name == "@" || strings.EqualFold(strings.TrimSuffix(name, "."), zone)) {
			p.Warnings = append(p.Warnings, importNotice{rowNum, "root_authority_skipped", "已跳过根域名 NS/SOA 权威记录"})
			continue
		}
		if kind == "显性URL" {
			kind = "REDIRECT_URL"
		}
		if kind == "隐性URL" {
			kind = "FORWARD_URL"
		}
		record := importItem{Record: dns.Record{Name: name, Type: kind, Value: value, TTL: max(600, minTTL), Enabled: true}, SourceRow: rowNum, Valid: true}
		issue := func(code, message string) {
			record.Valid = false
			p.Issues = append(p.Issues, importNotice{rowNum, code, message})
		}
		record.rrset, record.rrsetSize = column("rrset"), column("rrset_size")
		if record.rrset == "" && record.rrsetSize != "" {
			issue("invalid_rrset", "多值记录缺少 rrset 组号")
		}
		if _, present := columns["enabled"]; present {
			enabled, valid := importBool(column("enabled"), false)
			record.Enabled = enabled && valid
			if !valid {
				issue("invalid_enabled", "启用状态不明确，请填写 true 或 false")
			} else if !enabled && !caps.Status {
				issue("unsupported_disabled", "此平台不支持导入停用记录，已阻止导入以免意外启用")
			}
		}
		if _, present := columns["proxied"]; present {
			proxied, valid := importBool(column("proxied"), true)
			record.Proxied, record.proxySpecified = proxied, true
			if !valid {
				issue("invalid_proxied", "代理状态不明确，请填写 true 或 false")
			}
		}
		if raw := column("ttl"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				issue("invalid_ttl", "TTL 需为正整数")
			} else {
				record.TTL = n
				if n < minTTL {
					record.TTL = minTTL
					p.Warnings = append(p.Warnings, importNotice{rowNum, "ttl_adjusted", fmt.Sprintf("TTL 已从 %d 调整为平台最小值 %d", n, minTTL)})
				}
			}
		}
		if raw := column("weight"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 {
				issue("invalid_weight", "权重需为非负整数")
			} else {
				record.Weight = &n
			}
		}
		record.Remark = column("remark")
		if kind == "MX" {
			priority := 1
			raw := column("priority")
			if match := importMXValue.FindStringSubmatch(value); len(match) > 0 {
				record.Value = match[1]
				if raw == "" {
					raw = match[2]
				}
			}
			if raw != "" {
				n, err := strconv.ParseUint(raw, 10, 16)
				if err != nil {
					issue("invalid_priority", "MX 优先级需为 0–65535")
				} else {
					priority = int(n)
				}
			} else if record.rrset != "" {
				issue("invalid_priority", "多值 MX 记录须逐行填写优先级")
			}
			record.Priority = &priority
		}
		requested := column("line")
		line, found := byLine[requested]
		if !found {
			line, found = byLine[canonicalImportLine(requested)]
		}
		if !found {
			line = defaultLine
			record.LineFallback = requested != "" && canonicalImportLine(requested) != "默认"
		}
		record.Line, record.LineName = line.ID, line.Name
		record.lineSpecified = found && requested != ""
		if record.LineFallback {
			p.Warnings = append(p.Warnings, importNotice{rowNum, "line_fallback", fmt.Sprintf("线路“%s”未匹配，请核对预览中的目标线路", requested)})
		}
		if (kind == "REDIRECT_URL" || kind == "FORWARD_URL") && !caps.Redirect {
			issue("unsupported_redirect", "此平台不支持 URL 跳转记录")
		}
		if err := dns.ValidateProviderRecord(record.Record, zone, caps); err != nil {
			issue("invalid_record", err.Error())
		}
		p.Items = append(p.Items, record)
	}
	return p, nil
}

// prepareForProvider handles write semantics not represented in Capabilities.
// The batch form submits valid items only, so never leave a partial RRset valid.
func (p *importPreview) prepareForProvider(target dns.Descriptor, lines []dns.Line) {
	canProxy := target.ID == "cloudflare" || target.ID == "aliyunesa"
	proxyLines := map[bool]dns.Line{false: {ID: "0", Name: "仅DNS"}, true: {ID: "1", Name: "代理"}}
	if canProxy {
		for _, line := range lines {
			proxyLines[line.ID == "1"] = line
		}
	}
	groups := make(map[string][]int)
	for i := range p.Items {
		item := &p.Items[i]
		if item.rrset != "" {
			groups[item.rrset] = append(groups[item.rrset], i)
		}
		if canProxy {
			// Both adapters interpret Line == "1" as proxied even if Proxied is false.
			if !item.proxySpecified {
				item.Proxied = item.Line == "1"
			} else {
				line := proxyLines[item.Proxied]
				if item.lineSpecified && item.Line != line.ID {
					p.Warnings = append(p.Warnings, importNotice{item.SourceRow, "proxy_line_adjusted", fmt.Sprintf("线路与代理状态冲突，已按代理列改为“%s”", line.Name)})
				}
				item.Line, item.LineName = line.ID, line.Name
			}
		}
		if item.Proxied && (!canProxy || (item.Type != "A" && item.Type != "AAAA" && item.Type != "CNAME")) {
			item.Valid = false
			p.Issues = append(p.Issues, importNotice{item.SourceRow, "unsupported_proxy", "此平台或记录类型不支持代理，已阻止导入以免暴露源站"})
		}
		if item.Weight != nil && !target.Capabilities.Weight && item.Type != "SRV" {
			item.Weight = nil
			p.Warnings = append(p.Warnings, importNotice{item.SourceRow, "unsupported_weight", "此平台不支持记录权重，将忽略权重列"})
		}
		if item.Remark != "" && target.Capabilities.Remark == 0 {
			item.Remark = ""
			p.Warnings = append(p.Warnings, importNotice{item.SourceRow, "unsupported_remark", "此平台不支持备注，将忽略备注列"})
		}
	}
	p.prepareRRsets(groups, target.ID)
}

func (p *importPreview) prepareRRsets(groups map[string][]int, provider string) {
	merged := make(map[int]bool)
	for i := range p.Items {
		first := &p.Items[i]
		indexes := groups[first.rrset]
		if len(indexes) == 0 || indexes[0] != i {
			continue
		}
		if problem := p.checkRRset(indexes, provider); problem != "" {
			for _, index := range indexes {
				p.Items[index].Valid = false
			}
			p.Issues = append(p.Issues, importNotice{first.SourceRow, "invalid_rrset", problem})
			continue
		}
		if provider != "huawei" {
			p.Warnings = append(p.Warnings, importNotice{first.SourceRow, "rrset_split", fmt.Sprintf("此平台按单值写入，多值记录将拆成 %d 条独立记录", len(indexes))})
			continue
		}
		first.Values = []string{first.Value}
		for _, index := range indexes[1:] {
			first.Values = append(first.Values, p.Items[index].Value)
			merged[p.Items[index].SourceRow] = true
		}
	}
	p.Items = slices.DeleteFunc(p.Items, func(item importItem) bool { return merged[item.SourceRow] })
}

func (p *importPreview) checkRRset(indexes []int, provider string) string {
	first := p.Items[indexes[0]]
	for _, index := range indexes {
		row := p.Items[index]
		if len(indexes) < 2 || row.rrsetSize != strconv.Itoa(len(indexes)) {
			return "多值记录的行数与 rrset_size 不符，已阻止导入整组"
		}
		if !row.Valid {
			return fmt.Sprintf("多值记录的第 %d 行有错误，已阻止导入整组", row.SourceRow)
		}
		sameWeight := row.Weight == first.Weight || row.Weight != nil && first.Weight != nil && *row.Weight == *first.Weight
		if row.Name != first.Name || row.Type != first.Type || row.Line != first.Line || row.TTL != first.TTL ||
			row.Enabled != first.Enabled || row.Proxied != first.Proxied || row.Remark != first.Remark || !sameWeight {
			return "同一 rrset 的记录属性不一致，已阻止导入整组"
		}
		if provider == "huawei" && row.Type == "MX" && *row.Priority != *first.Priority {
			return "华为云批量写入不支持同组 MX 使用不同优先级，已阻止导入整组，请在平台上手动设置"
		}
	}
	return ""
}

func canonicalImportLine(value string) string {
	name := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		if strings.ContainsRune("＿－—–-", r) {
			return '_'
		}
		return r
	}, value)
	for strings.Contains(name, "__") {
		name = strings.ReplaceAll(name, "__", "_")
	}
	name = strings.Trim(name, "_")
	aliases := map[string]string{"全网默认": "默认", "默认线路": "默认", "default": "默认", "中国地区": "境内", "中国大陆": "境内", "中国内地": "境内", "海外": "境外", "海外线路": "境外", "worldwide": "境外", "全球(不含中国内地)": "境外", "港澳台及海外": "境外", "搜索引擎线路": "搜索引擎", "电信通/长宽": "长城宽带", "方正": "方正宽带", "华数": "华数宽带", "中国港澳台": "港澳台地区", "东非洲地区": "东非地区", "南非洲地区": "南非地区", "西非洲地区": "西非地区", "北非洲地区": "北非地区", "中非洲地区": "中非地区", "亚太地区": "亚洲", "northamerica": "北美洲", "southamerica": "南美洲", "europe": "欧洲", "asia": "亚洲", "oceania": "大洋洲", "africa": "非洲"}
	if alias := aliases[strings.ToLower(name)]; alias != "" {
		return alias
	}
	name = importRegion.ReplaceAllString(name, "$1")
	prefixes := []string{"中国地区_", "中国大陆_", "中国_", "东北_", "华东_", "华中_", "华南_", "西北_", "西南_", "非洲_", "亚洲_", "欧洲_", "北美洲_", "南美洲_", "大洋洲_", "全球_"}
	for {
		previous := name
		for _, prefix := range prefixes {
			name = strings.TrimPrefix(name, prefix)
		}
		if name == previous {
			break
		}
	}
	name = importCarrier.ReplaceAllString(name, "$1")
	for _, carrier := range []string{"移动", "联通", "电信", "教育网", "广电", "铁通", "鹏博士", "科技网"} {
		if name != carrier && strings.HasSuffix(name, carrier) {
			name = carrier + "_" + strings.TrimSuffix(strings.TrimSuffix(name, carrier), "_")
			break
		}
	}
	if alias := aliases[strings.ToLower(name)]; alias != "" {
		return alias
	}
	return name
}
