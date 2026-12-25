package automation

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func validPlanPage(page, size int) bool {
	return page >= 1 && page <= 1000000 && size >= 1 && size <= 100
}

// ListDNSPlans paginates after filtering both domain grants so neither counts
// nor gaps disclose plans the caller may no longer read.
func ListDNSPlans(ctx context.Context, s *store.Store, p store.Principal, page, size int) (DNSPlanList, error) {
	out := DNSPlanList{Items: []DNSPlan{}, Pagination: map[string]int{"total": 0}}
	if !p.User.Enabled || p.User.ID == "" || p.DomainID != "" || !p.AllowsScope("dns:read") {
		return out, store.ErrForbidden
	}
	if !validPlanPage(page, size) {
		return out, errInvalidPlan
	}
	query := "SELECT id FROM dns_plans"
	var args []any
	if !p.Admin() || !p.AllowsScope("admin") {
		query += " WHERE owner_id=?"
		args = append(args, p.User.ID)
	}
	rows, err := s.DB.QueryContext(ctx, query+" ORDER BY created_at DESC,id DESC", args...)
	if err != nil {
		return out, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return out, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return out, err
	}
	for _, id := range ids {
		b, err := loadPlan(ctx, s, id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return out, err
		}
		if b.access(ctx, s, p, false) != nil {
			continue
		}
		pos := out.Pagination["total"]
		out.Pagination["total"]++
		if pos < (page-1)*size || len(out.Items) >= size {
			continue
		}
		plan, _, err := b.describe(ctx, s, p)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, plan)
	}
	return out, ctx.Err()
}

func (b savedPlan) describe(ctx context.Context, s *store.Store, p store.Principal) (DNSPlan, map[string]planItem, error) {
	plan := b.DNSPlan
	id := b.JobID
	if b.ApplyJobID != "" {
		id = b.ApplyJobID
	}
	j, err := s.Job(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		plan.Status = "expired"
		plan.BlockedReason = "任务已清理，请重新采集"
		return plan, nil, nil
	}
	if err != nil {
		return plan, nil, err
	}
	if !b.matches(j) {
		return plan, nil, errPlanChanged
	}
	plan.JobState = j.State
	if j.State == "failed" || j.State == "cancelled" || j.State == "unknown" || j.State == "partial" {
		plan.ErrorMessage = j.ErrorMessage
	}
	if b.Status == "collecting" && planTerminal(j.State) {
		plan.Status = "failed"
	}
	if (plan.Status == "ready" || plan.Status == "collecting") && !time.Now().Before(b.Expires) {
		plan.Status = "expired"
		plan.BlockedReason = errPlanExpired.Message
	}
	var items map[string]planItem
	if b.Status == "claimed" {
		items, err = readPlanItems(ctx, s, b.ID)
		if err != nil {
			return plan, nil, err
		}
	}
	if plan.Status != "ready" && plan.Status != "claimed" {
		return plan, items, nil
	}
	if b.access(ctx, s, p, true) != nil {
		plan.BlockedReason = "当前授权只允许查看"
		return plan, items, nil
	}
	if b.verify(ctx, s) != nil {
		plan.BlockedReason = errPlanChanged.Message
		return plan, items, nil
	}
	if plan.Status == "ready" {
		if j.State != "succeeded" {
			plan.BlockedReason = "采集任务尚未成功完成"
			return plan, items, nil
		}
		plan.CanUpdate = b.enabled("update")
		plan.CanApply = b.enabled("create") || plan.CanUpdate
		if !plan.CanApply {
			plan.BlockedReason = errPlanDisabled.Message
		}
	} else {
		plan.CanRetry, plan.CanReconcile = planRecoveryOptions(ctx, s, p, b, j, items)
		if b.Mode != "cluster" && b.Mode != "reverse" && planTerminal(j.State) {
			for _, it := range items {
				if it.Owned && it.State == "success" {
					plan.CanReverse = true
					break
				}
			}
		}
	}
	return plan, items, nil
}

func publicPlanRows(rows []dns.Record) []dns.Record {
	out := make([]dns.Record, len(rows))
	for i, r := range rows {
		r.ID, r.Version, r.Remark, r.Metadata = "", "", "", nil
		if strings.EqualFold(r.Type, "TXT") {
			r.Value = "[已隐藏]"
			r.Values = nil
		}
		out[i] = r
	}
	return out
}

// GetDNSPlan validates the immutable snapshot digest before exposing the
// selected groups. Capability flags reflect the current grants and switches.
func GetDNSPlan(ctx context.Context, s *store.Store, p store.Principal, id, kind string, page, size int) (DNSPlanPage, error) {
	out := DNSPlanPage{Items: []DNSPlanGroup{}, Pagination: map[string]int{"total": 0}}
	if !validPlanPage(page, size) || !slices.Contains([]string{"", "same", "add", "conflict", "unsupported", "target_only"}, kind) {
		return out, errInvalidPlan
	}
	b, err := loadPlan(ctx, s, id)
	if err != nil {
		return out, err
	}
	if err = b.access(ctx, s, p, false); err != nil {
		return out, err
	}
	plan, items, err := b.describe(ctx, s, p)
	if err != nil {
		return out, err
	}
	out.Plan = plan
	if b.Status != "ready" && b.Status != "claimed" {
		return out, nil
	}
	v, err := b.view(ctx, s)
	if err != nil {
		return out, err
	}
	for _, g := range v.diff {
		if kind != "" && kind != g.Kind {
			continue
		}
		pos := out.Pagination["total"]
		out.Pagination["total"]++
		if pos < (page-1)*size || len(out.Items) >= size {
			continue
		}
		action, reason := v.action(g)
		if action != "skip" && plan.Status == "ready" && !b.enabled(action) {
			action, reason = "skip", errPlanDisabled.Message
		}
		reasons := append([]string{}, g.Reasons...)
		if reason != "" {
			reasons = append(reasons, reason)
		}
		out.Items = append(out.Items, DNSPlanGroup{Key: g.Key, Name: g.Name, Type: g.Type, Line: g.Line, Route: g.Route, Kind: g.Kind, Reasons: reasons, Source: publicPlanRows(g.Source), Target: publicPlanRows(g.Target), Action: action, Result: items[g.Key].State})
	}
	if err = b.access(ctx, s, p, false); err != nil {
		return DNSPlanPage{}, err
	}
	return out, nil
}
