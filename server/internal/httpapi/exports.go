package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/go-chi/chi/v5"
	"github.com/xuri/excelize/v2"
)

const exportMaxRows = 100000

type exportValue struct {
	value, priority string
}

// Huawei exposes the first MX priority on Record and keeps the individual
// priorities in metadata.records. Never copy arbitrary provider metadata to Excel.
func exportRecordValues(record dns.Record) ([]exportValue, error) {
	values := record.Values
	if len(values) == 0 {
		values = []string{record.Value}
	}
	priority := ""
	if record.Priority != nil {
		priority = strconv.Itoa(*record.Priority)
	}
	result := make([]exportValue, len(values))
	for i, value := range values {
		result[i] = exportValue{value, priority}
	}
	if len(values) < 2 || !strings.EqualFold(record.Type, "MX") {
		return result, nil
	}
	invalid := errors.New("多值 MX 记录的优先级与记录值不匹配，无法安全导出")
	if len(record.Metadata) == 0 {
		if record.Priority == nil || *record.Priority < 0 || *record.Priority > 65535 {
			return nil, invalid
		}
		return result, nil
	}
	var metadata struct {
		Records []string `json:"records"`
	}
	if json.Unmarshal(record.Metadata, &metadata) != nil || len(metadata.Records) != len(values) {
		return nil, invalid
	}
	for i, raw := range metadata.Records {
		fields := strings.Fields(raw)
		if len(fields) != 2 || !strings.EqualFold(strings.TrimSuffix(fields[1], "."), strings.TrimSuffix(values[i], ".")) {
			return nil, invalid
		}
		n, err := strconv.ParseUint(fields[0], 10, 16)
		if err != nil {
			return nil, invalid
		}
		result[i].priority = strconv.FormatUint(n, 10)
	}
	return result, nil
}

func (a *API) recordExport(w http.ResponseWriter, r *http.Request) {
	d, p, ok := a.domainProvider(w, r, "dns:read")
	if !ok {
		return
	}
	rows := []dns.Record{}
	dataRows := 0
	for page := 1; ; page++ {
		opts := recordListOptions(r)
		opts.Page = page
		opts.PageSize = 1000
		result, err := p.ListRecords(r.Context(), opts)
		if err != nil {
			a.providerError(w, r, err)
			return
		}
		for _, row := range result.Rows {
			dataRows += max(1, len(row.Values))
			if dataRows > exportMaxRows {
				a.fail(w, r, 413, "export_limit", "展开多值记录后超过10万行，请增加筛选条件")
				return
			}
		}
		rows = append(rows, result.Rows...)
		if len(result.Rows) == 0 || len(rows) >= result.Total {
			break
		}
	}
	book := excelize.NewFile()
	defer book.Close()
	headers := []string{"name", "type", "value", "line", "ttl", "priority", "weight", "remark", "enabled", "proxied", "id", "rrset", "rrset_size"}
	tooLong := errors.New("单元格内容超过 Excel 长度限制，无法完整导出")
	write := func(row int, values []string) error {
		for i, v := range values {
			// SetCellStr keeps formula-like TXT literal but silently truncates long cells.
			if len(v) > excelize.TotalCellChars {
				units := 0
				for _, ch := range v {
					units += utf16.RuneLen(ch)
				}
				if units > excelize.TotalCellChars {
					return tooLong
				}
			}
			cell, _ := excelize.CoordinatesToCellName(i+1, row)
			if err := book.SetCellStr("Sheet1", cell, v); err != nil {
				return err
			}
		}
		return nil
	}
	if err := write(1, headers); err != nil {
		a.internal(w, r, err)
		return
	}
	sheetRow := 2
	for i, row := range rows {
		values, err := exportRecordValues(row)
		if err != nil {
			a.fail(w, r, 422, "invalid_record_set", err.Error())
			return
		}
		weight, group, size := "", "", ""
		if len(values) > 1 {
			group, size = strconv.Itoa(i+1), strconv.Itoa(len(values))
		}
		if row.Weight != nil {
			weight = strconv.Itoa(*row.Weight)
		}
		for _, item := range values {
			err := write(sheetRow, []string{row.Name, row.Type, item.value, row.Line, strconv.Itoa(row.TTL), item.priority, weight, row.Remark, strconv.FormatBool(row.Enabled), strconv.FormatBool(row.Proxied), row.ID, group, size})
			if errors.Is(err, tooLong) {
				a.fail(w, r, 422, "export_cell_limit", tooLong.Error())
				return
			}
			if err != nil {
				a.internal(w, r, err)
				return
			}
			sheetRow++
		}
	}
	buffer, err := book.WriteToBuffer()
	if err != nil {
		a.internal(w, r, err)
		return
	}
	if err = a.Store.Audit(r.Context(), principal(r).User.ID, "record.export", "domain", chi.URLParam(r, "id"), d.ID, "", map[string]any{"format": "xlsx", "count": len(rows)}); err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]any{"content": base64.StdEncoding.EncodeToString(buffer.Bytes()), "base64": true, "filename": fmt.Sprintf("%s-records.xlsx", d.ASCIIName), "content_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "total": len(rows)})
}
