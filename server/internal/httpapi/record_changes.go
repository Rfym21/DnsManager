package httpapi

import (
	"context"
	"fmt"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"net/http"
	"strings"
)

type recordChangeRequest struct {
	DomainIDs []string `json:"domain_ids"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Value     string   `json:"value"`
	TTL       int      `json:"ttl"`
	Priority  *int     `json:"priority"`
}
type recordChangePlan struct {
	DomainID string       `json:"domain_id"`
	Name     string       `json:"domain_name"`
	Records  []dns.Record `json:"records"`
	Error    string       `json:"error,omitempty"`
}

func planRecordChange(ctx context.Context, p dns.Provider, zone string, req recordChangeRequest) ([]dns.Record, error) {
	all := []dns.Record{}
	for page := 1; ; page++ {
		result, err := p.ListRecords(ctx, dns.ListOptions{Name: req.Name, Page: page, PageSize: 100})
		if err != nil {
			return nil, err
		}
		for _, row := range result.Rows {
			if strings.EqualFold(row.Name, req.Name) {
				all = append(all, row)
			}
		}
		if len(result.Rows) == 0 || page*100 >= result.Total {
			break
		}
		if page >= 100 {
			return nil, fmt.Errorf("记录过多，请缩小范围")
		}
	}
	matching := []dns.Record{}
	for _, row := range all {
		if strings.EqualFold(row.Type, req.Type) {
			matching = append(matching, row)
		}
	}
	if len(matching) == 0 && (req.Type == "A" || req.Type == "AAAA" || req.Type == "CNAME") {
		for _, row := range all {
			if row.Type == "A" || row.Type == "AAAA" || row.Type == "CNAME" {
				matching = append(matching, row)
			}
		}
	}
	defaultLine := map[string]bool{"": true, "0": true, "default": true, "__default__": true}
	if lines, err := p.Lines(ctx); err == nil {
		for _, line := range lines {
			if line.Name == "默认" || strings.EqualFold(line.Name, "default") {
				defaultLine[line.ID] = true
			}
		}
	}
	preferred := []dns.Record{}
	for _, row := range matching {
		if defaultLine[row.Line] {
			preferred = append(preferred, row)
		}
	}
	if len(preferred) > 0 {
		matching = preferred
	}
	if len(matching) == 0 {
		return nil, fmt.Errorf("没有可修改的匹配记录")
	}
	for i := range matching {
		matching[i].Version = recordVersion(matching[i])
		matching[i].Type = req.Type
		matching[i].Value = req.Value
		matching[i].Values = nil
		if req.TTL > 0 {
			matching[i].TTL = req.TTL
		}
		if req.Priority != nil {
			matching[i].Priority = req.Priority
		}
		if err := dns.ValidateProviderRecord(matching[i], zone, p.Descriptor().Capabilities); err != nil {
			return nil, err
		}
	}
	return matching, nil
}
func (a *API) previewRecordChange(w http.ResponseWriter, r *http.Request) {
	var req recordChangeRequest
	if !a.decode(w, r, &req) {
		return
	}
	req.Type = strings.ToUpper(req.Type)
	if len(req.DomainIDs) == 0 || len(req.DomainIDs) > 200 || req.Name == "" || req.Value == "" || req.Type == "" {
		a.fail(w, r, 400, "invalid_batch", "请选择域名并填写主机、类型和记录值")
		return
	}
	for _, id := range req.DomainIDs {
		access, ok := a.authorizeRecords(w, r, id, "dns:write")
		if !ok {
			return
		}
		if !access.Can("dns:read") || !access.Allows(req.Name, req.Type, "update") {
			a.fail(w, r, 403, "forbidden", "无权修改目标主机或记录类型")
			return
		}
	}
	items := []recordChangePlan{}
	seen := map[string]bool{}
	for _, id := range req.DomainIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		plan := recordChangePlan{DomainID: id, Records: []dns.Record{}}
		d, err := a.Store.Domain(r.Context(), id)
		if err == nil {
			plan.Name = d.Name
			var accountProvider dns.Provider
			account, readErr := a.Store.Account(r.Context(), d.AccountID)
			err = readErr
			if err == nil {
				accountProvider, err = a.DNSFactory(account.Provider, account.Config, d.ProviderDomainID, d.ASCIIName)
				if err == nil {
					accountProvider, err = a.Store.RecordProvider(r.Context(), principal(r), id, accountProvider)
					if err == nil {
						plan.Records, err = planRecordChange(r.Context(), accountProvider, d.ASCIIName, req)
					}
				}
			}
		}
		if err != nil {
			plan.Error = err.Error()
			plan.Records = []dns.Record{}
		}
		items = append(items, plan)
	}
	send(w, 200, map[string]any{"items": items})
}
