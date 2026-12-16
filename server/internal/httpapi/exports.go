package httpapi

import (
	"encoding/base64"
	"fmt"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/go-chi/chi/v5"
	"github.com/xuri/excelize/v2"
	"net/http"
	"strconv"
)

func (a *API) recordExport(w http.ResponseWriter, r *http.Request) {
	d, p, ok := a.domainProvider(w, r, "dns:read")
	if !ok {
		return
	}
	rows := []dns.Record{}
	for page := 1; ; page++ {
		opts := recordListOptions(r)
		opts.Page = page
		opts.PageSize = 1000
		result, err := p.ListRecords(r.Context(), opts)
		if err != nil {
			a.providerError(w, r, err)
			return
		}
		rows = append(rows, result.Rows...)
		if len(result.Rows) == 0 || len(rows) >= result.Total {
			break
		}
		if len(rows) >= 100000 {
			a.fail(w, r, 413, "export_limit", "记录超过10万条，请增加筛选条件")
			return
		}
	}
	book := excelize.NewFile()
	defer book.Close()
	headers := []string{"name", "type", "value", "line", "ttl", "priority", "weight", "remark", "enabled", "proxied", "id"}
	write := func(row int, values []string) error {
		for i, v := range values {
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
	for i, row := range rows {
		priority, weight := "", ""
		if row.Priority != nil {
			priority = strconv.Itoa(*row.Priority)
		}
		if row.Weight != nil {
			weight = strconv.Itoa(*row.Weight)
		}
		if err := write(i+2, []string{row.Name, row.Type, row.Value, row.Line, strconv.Itoa(row.TTL), priority, weight, row.Remark, strconv.FormatBool(row.Enabled), strconv.FormatBool(row.Proxied), row.ID}); err != nil {
			a.internal(w, r, err)
			return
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
