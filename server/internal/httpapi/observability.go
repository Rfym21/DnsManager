package httpapi

import (
	"database/sql"
	"encoding/json"
	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/go-chi/chi/v5"
	"net/http"
	"strings"
	"time"
)

func (a *API) monitorHistory(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	o, err := a.Store.Object(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		a.internal(w, r, err)
		return
	}
	if o.Kind != "monitors" {
		a.fail(w, r, 404, "not_found", "监控不存在")
		return
	}
	if r.Method == "DELETE" {
		var req struct {
			Before time.Time `json:"before"`
		}
		if !a.decode(w, r, &req) {
			return
		}
		if req.Before.IsZero() || req.Before.After(time.Now()) {
			a.fail(w, r, 400, "invalid_date", "请选择过去的清理截止时间")
			return
		}
		var old time.Time
		if err = a.Store.Setting(r.Context(), "monitor_history_cutoff:"+o.ID, &old); err != nil && err != sql.ErrNoRows {
			a.internal(w, r, err)
			return
		}
		if req.Before.Before(old) {
			req.Before = old
		}
		if err = a.Store.Audit(r.Context(), principal(r).User.ID, "monitor.history.cleanup", "monitors", o.ID, o.DomainID, "", map[string]any{"before": req.Before}); err != nil {
			a.internal(w, r, err)
			return
		}
		if err = a.Store.SaveSetting(r.Context(), "monitor_history_cutoff:"+o.ID, req.Before); err != nil {
			a.internal(w, r, err)
			return
		}
		send(w, 200, map[string]bool{"ok": true})
		return
	}
	a.auditQuery(w, r, true)
}
func (a *API) auditQuery(w http.ResponseWriter, r *http.Request, history bool) {
	p := principal(r)
	if p.Token && !p.AllowsScope("admin") && p.DomainID == "" {
		a.fail(w, r, 403, "forbidden", "此凭据不能读取审计日志")
		return
	}
	filters := []string{}
	args := []any{}
	q := r.URL.Query()
	if domain := q.Get("domain_name"); domain != "" {
		filters = append(filters, "domain_id IN (SELECT id FROM domains WHERE name LIKE ?)")
		args = append(args, "%"+domain+"%")
	}
	if p.DomainID != "" {
		filters = append(filters, "domain_id=?")
		args = append(args, p.DomainID)
	} else if !p.Admin() {
		filters = append(filters, "actor_id=? AND ((domain_id IS NULL AND (action LIKE 'auth.%' OR NOT EXISTS (SELECT 1 FROM record_grants guard WHERE guard.user_id=?))) OR EXISTS (SELECT 1 FROM domain_grants g WHERE g.user_id=? AND g.domain_id=audit_events.domain_id AND NOT EXISTS (SELECT 1 FROM record_grants rg WHERE rg.user_id=g.user_id AND rg.domain_id=g.domain_id)))")
		args = append(args, p.User.ID, p.User.ID, p.User.ID)
	}
	if domain := q.Get("domain_id"); domain != "" {
		if !a.authorizeDomain(w, r, domain, "dns:read") {
			return
		}
		filters = append(filters, "domain_id=?")
		args = append(args, domain)
	}
	for _, key := range []string{"actor_id", "resource_id", "action"} {
		if value := q.Get(key); value != "" {
			filters = append(filters, key+"=?")
			args = append(args, value)
		}
	}
	if search := q.Get("search"); search != "" {
		cast := "CAST(detail AS TEXT)"
		if a.Store.Dialect() == database.MySQL {
			cast = "CAST(detail AS CHAR)"
		}
		filters = append(filters, "(action LIKE ? OR resource_id LIKE ? OR "+cast+" LIKE ? OR actor_id IN (SELECT id FROM users WHERE username LIKE ?))")
		for i := 0; i < 4; i++ {
			args = append(args, "%"+search+"%")
		}
	}
	for _, key := range []string{"from", "to"} {
		if value := q.Get(key); value != "" {
			date, err := time.Parse(time.RFC3339, value)
			if err != nil {
				a.fail(w, r, 400, "invalid_date", "时间格式不正确")
				return
			}
			op := ">="
			if key == "to" {
				op = "<="
			}
			filters = append(filters, "created_at"+op+"?")
			args = append(args, date)
		}
	}
	if history {
		filters = append(filters, "action='monitor.switch' AND resource_id=?")
		args = append(args, chi.URLParam(r, "id"))
		var cutoff time.Time
		if err := a.Store.Setting(r.Context(), "monitor_history_cutoff:"+chi.URLParam(r, "id"), &cutoff); err != nil && err != sql.ErrNoRows {
			a.internal(w, r, err)
			return
		}
		if !cutoff.IsZero() {
			filters = append(filters, "created_at>?")
			args = append(args, cutoff)
		}
		if outcome := q.Get("outcome"); outcome != "" {
			value := "true"
			if outcome == "recovery" {
				value = "false"
			} else if outcome != "failure" {
				a.fail(w, r, 400, "invalid_outcome", "切换结果不正确")
				return
			}
			switch a.Store.Dialect() {
			case database.MySQL:
				filters = append(filters, "JSON_UNQUOTE(JSON_EXTRACT(detail,'$.switched'))=?")
				args = append(args, value)
			case database.PostgreSQL:
				filters = append(filters, "detail->>'switched'=?")
				args = append(args, value)
			default:
				filters = append(filters, "json_extract(detail,'$.switched')=?")
				args = append(args, value == "true")
			}
		}
	}
	where := ""
	if len(filters) > 0 {
		where = " WHERE " + strings.Join(filters, " AND ")
	}
	var total int
	if err := a.Store.DB.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM audit_events"+where, args...).Scan(&total); err != nil {
		a.internal(w, r, err)
		return
	}
	if q.Get("page_size") == "" {
		q.Set("page_size", "50")
		r.URL.RawQuery = q.Encode()
	}
	start, end := listBounds(r, total)
	args = append(args, end-start, start)
	rows, err := a.Store.DB.QueryContext(r.Context(), "SELECT id,actor_id,action,resource_type,resource_id,domain_id,request_id,detail,created_at FROM audit_events"+where+" ORDER BY id DESC LIMIT ? OFFSET ?", args...)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var actor, action, kind, resource, request string
		var domain *string
		var detail []byte
		var created time.Time
		if err = rows.Scan(&id, &actor, &action, &kind, &resource, &domain, &request, &detail, &created); err != nil {
			a.internal(w, r, err)
			return
		}
		items = append(items, map[string]any{"id": id, "actor_id": actor, "action": action, "resource_type": kind, "resource_id": resource, "domain_id": domain, "request_id": request, "detail": redactJSON(detail), "created_at": created})
	}
	if err = rows.Err(); err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]any{"items": items, "pagination": map[string]int{"total": total}})
}

func (a *API) monitorOverview(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	objects, err := a.Store.Objects(r.Context(), "monitors")
	if err != nil {
		a.internal(w, r, err)
		return
	}
	ids := map[string]bool{}
	for _, o := range objects {
		ids[o.ID] = true
	}
	if id := r.URL.Query().Get("id"); id != "" && !ids[id] {
		a.fail(w, r, 404, "not_found", "监控不存在")
		return
	}
	items := []map[string]any{}
	active, switched, runs, switches := 0, 0, int64(0), 0
	for _, o := range objects {
		if id := r.URL.Query().Get("id"); id != "" && o.ID != id {
			continue
		}
		var d automation.MonitorData
		if err = json.Unmarshal(o.Data, &d); err != nil {
			a.internal(w, r, err)
			return
		}
		var count int
		if err = a.Store.DB.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM audit_events WHERE action='monitor.switch' AND resource_id=? AND created_at>=?", o.ID, time.Now().Add(-24*time.Hour)).Scan(&count); err != nil {
			a.internal(w, r, err)
			return
		}
		lastError := d.State.LastProbe.Error
		var jobState, message string
		var updated time.Time
		err = a.Store.DB.QueryRowContext(r.Context(), "SELECT state,error_message,updated_at FROM jobs WHERE resource_id=? ORDER BY created_at DESC,id DESC LIMIT 1", o.ID).Scan(&jobState, &message, &updated)
		if err != nil && err != sql.ErrNoRows {
			a.internal(w, r, err)
			return
		}
		if message != "" {
			lastError = message
		}
		items = append(items, map[string]any{"id": o.ID, "name": o.Name, "active": o.Active, "state": d.State, "run_count": d.State.RunCount, "switch_count_24h": count, "last_error": lastError, "job_state": jobState, "job_updated_at": updated})
		if o.Active {
			active++
		}
		if d.State.Switched {
			switched++
		}
		runs += d.State.RunCount
		switches += count
	}
	var last sql.NullTime
	if err = a.Store.DB.QueryRowContext(r.Context(), "SELECT last_seen FROM worker_heartbeats ORDER BY last_seen DESC LIMIT 1").Scan(&last); err != nil && err != sql.ErrNoRows {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]any{"items": items, "total": len(items), "active": active, "switched": switched, "run_count": runs, "switch_count_24h": switches, "worker_running": last.Valid && time.Since(last.Time) < time.Minute, "worker_last_seen": last})
}

func (a *API) dashboardMetrics(r *http.Request, result map[string]any) error {
	for _, key := range []string{"certificates_issued", "certificates_pending", "certificates_failed", "certificates_expiring", "certificates_expired", "monitors_active", "monitors_healthy", "monitors_unhealthy", "monitors_switched", "deployments_succeeded", "deployments_failed", "deployments_pending"} {
		result[key] = 0
	}
	inc := func(key string) { result[key] = result[key].(int) + 1 }
	for _, kind := range []string{"certificates", "monitors", "deployments"} {
		objects, err := a.Store.Objects(r.Context(), kind)
		if err != nil {
			return err
		}
		for _, o := range objects {
			switch kind {
			case "certificates":
				var d automation.CertificateData
				if err = json.Unmarshal(o.Data, &d); err != nil {
					return err
				}
				key := "certificates_pending"
				if d.Status == "issued" {
					key = "certificates_issued"
				}
				if d.Status == "failed" {
					key = "certificates_failed"
				}
				inc(key)
				if !d.NotAfter.IsZero() {
					if d.NotAfter.Before(time.Now()) {
						inc("certificates_expired")
					} else if time.Until(d.NotAfter) <= 30*24*time.Hour {
						inc("certificates_expiring")
					}
				}
			case "monitors":
				var d automation.MonitorData
				if err = json.Unmarshal(o.Data, &d); err != nil {
					return err
				}
				if o.Active {
					inc("monitors_active")
				}
				if d.State.Switched {
					inc("monitors_switched")
				}
				if d.State.Healthy != nil {
					if *d.State.Healthy {
						inc("monitors_healthy")
					} else {
						inc("monitors_unhealthy")
					}
				}
			case "deployments":
				var state string
				err = a.Store.DB.QueryRowContext(r.Context(), "SELECT state FROM jobs WHERE resource_id=? ORDER BY created_at DESC,id DESC LIMIT 1", o.ID).Scan(&state)
				if err != nil && err != sql.ErrNoRows {
					return err
				}
				key := "deployments_pending"
				if state == "succeeded" {
					key = "deployments_succeeded"
				}
				if state == "failed" || state == "partial" || state == "unknown" {
					key = "deployments_failed"
				}
				inc(key)
			}
		}
	}
	var count int
	if err := a.Store.DB.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM audit_events WHERE action='monitor.switch' AND created_at>=?", time.Now().Add(-24*time.Hour)).Scan(&count); err != nil {
		return err
	}
	result["monitor_switches_24h"] = count
	if err := a.Store.DB.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM worker_heartbeats WHERE last_seen>=?", time.Now().Add(-time.Minute)).Scan(&count); err != nil {
		return err
	}
	result["workers_running"] = count
	return nil
}
