package httpapi

import (
	"encoding/json"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

func listBounds(r *http.Request, total int) (int, int) {
	if r.URL.Query().Get("page") == "" && r.URL.Query().Get("page_size") == "" && r.URL.Query().Get("offset") == "" {
		return 0, total
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 50
	}
	size = min(size, 1000)
	start := min((min(page, 1000000)-1)*size, total)
	if raw := r.URL.Query().Get("offset"); raw != "" {
		offset, _ := strconv.Atoi(raw)
		start = min(max(offset, 0), total)
	}
	return start, min(start+size, total)
}
func domainMatches(d store.Domain, q url.Values) bool {
	if !q.Has("category") && q.Get("cid") == "0" && d.Category != "" {
		return false
	}
	for key, value := range map[string]string{"account_id": d.AccountID, "category": d.Category, "provider": d.Provider} {
		if q.Get(key) != "" && q.Get(key) != value {
			return false
		}
	}
	if value := q.Get("hidden"); value != "" && strconv.FormatBool(d.Hidden) != value {
		return false
	}
	if state := q.Get("expiry_status"); state != "" {
		switch state {
		case "unknown":
			return d.ExpiresAt == nil
		case "expired":
			return d.ExpiresAt != nil && d.ExpiresAt.Before(time.Now())
		case "expiring":
			return d.ExpiresAt != nil && !d.ExpiresAt.Before(time.Now()) && time.Until(*d.ExpiresAt) <= 30*24*time.Hour
		case "valid":
			return d.ExpiresAt != nil && time.Until(*d.ExpiresAt) > 30*24*time.Hour
		}
	}
	return true
}
func sortDomains(ds []store.Domain, q url.Values) {
	key := q.Get("sort")
	desc := q.Get("order") == "desc"
	sort.SliceStable(ds, func(i, j int) bool {
		a, b := ds[i], ds[j]
		cmp := strings.Compare(a.Name, b.Name)
		switch key {
		case "expires_at":
			var at, bt time.Time
			if a.ExpiresAt != nil {
				at = *a.ExpiresAt
			}
			if b.ExpiresAt != nil {
				bt = *b.ExpiresAt
			}
			cmp = at.Compare(bt)
		case "created_at":
			cmp = a.CreatedAt.Compare(b.CreatedAt)
		case "category":
			cmp = strings.Compare(a.Category, b.Category)
		}
		if cmp == 0 {
			cmp = strings.Compare(a.ID, b.ID)
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
}
func filterObjects(objects []store.Object, q url.Values) []store.Object {
	out := []store.Object{}
	for _, o := range objects {
		var data map[string]any
		json.Unmarshal(o.Data, &data)
		searchable := o.Name + " " + o.ID + " " + string(redactJSON(o.Data))
		switch q.Get("search_field") {
		case "host":
			record, _ := data["record"].(map[string]any)
			searchable = strValue(data["domain_name"]) + " " + strValue(data["name"]) + " " + strValue(record["name"]) + " " + strings.Join(stringSlice(data["record_names"]), " ")
		case "record_id", "main_value", "backup_value":
			searchable = strValue(data[q.Get("search_field")])
		case "record_value":
			record, _ := data["record"].(map[string]any)
			searchable = strValue(record["value"])
		case "remark":
			searchable = o.Name
		}
		if search := strings.ToLower(q.Get("search")); search != "" && !strings.Contains(strings.ToLower(searchable), search) {
			continue
		}
		if q.Get("domain_id") != "" && o.DomainID != q.Get("domain_id") {
			continue
		}
		match := true
		if id := q.Get("id"); id != "" && o.ID != id {
			match = false
		}
		if v := q.Get("remark"); v != "" && o.Name != v {
			match = false
		}
		if v := q.Get("certificate_domain"); v != "" && !strings.Contains(strings.ToLower(strings.Join(stringSlice(data["domains"]), " ")), strings.ToLower(v)) {
			match = false
		}
		if v := q.Get("statuses"); v != "" {
			found := false
			for _, s := range strings.Split(v, ",") {
				if strValue(data["status"]) == s {
					found = true
				}
			}
			match = match && found
		}
		if v := q.Get("healthy"); v != "" {
			state, _ := data["state"].(map[string]any)
			healthy, ok := state["healthy"].(bool)
			match = match && ok && strconv.FormatBool(healthy) == v
		}
		if v := q.Get("job_state"); v != "" {
			state := strValue(data["job_state"])
			if v == "pending" {
				match = match && (state == "" || state == "queued" || state == "running" || state == "retry")
			} else {
				match = match && state == v
			}
		}
		if v := q.Get("schedule_type"); v != "" {
			schedule, _ := data["schedule"].(map[string]any)
			match = match && (v == "once" && schedule["mode"] == "once" || v == "periodic" && schedule["mode"] != "once")
		}
		if v := q.Get("expires_within"); v != "" {
			days, _ := strconv.Atoi(v)
			date, _ := time.Parse(time.RFC3339, strValue(data["not_after"]))
			match = match && time.Until(date) > 0 && time.Until(date) <= time.Duration(days)*24*time.Hour
		}
		for _, key := range []string{"account_id", "certificate_id", "provider", "source_provider", "status", "mode"} {
			if v := q.Get(key); v != "" && data[key] != v {
				match = false
			}
		}
		if v := q.Get("active"); v != "" && strconv.FormatBool(o.Active) != v {
			match = false
		}
		if v := q.Get("expiry_status"); v != "" {
			date, _ := time.Parse(time.RFC3339, strValue(data["not_after"]))
			switch v {
			case "unknown":
				match = match && date.IsZero()
			case "expired":
				match = match && !date.IsZero() && date.Before(time.Now())
			case "expiring":
				match = match && !date.Before(time.Now()) && time.Until(date) <= 30*24*time.Hour
			case "valid":
				match = match && time.Until(date) > 30*24*time.Hour
			}
		}
		if match {
			out = append(out, o)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		cmp := 0
		switch q.Get("sort") {
		case "name":
			cmp = strings.Compare(a.Name, b.Name)
		case "created_at":
			cmp = a.CreatedAt.Compare(b.CreatedAt)
		case "updated_at":
			cmp = a.UpdatedAt.Compare(b.UpdatedAt)
		default:
			return false
		}
		if cmp == 0 {
			cmp = strings.Compare(a.ID, b.ID)
		}
		if q.Get("order") == "desc" {
			return cmp > 0
		}
		return cmp < 0
	})
	return out
}
func stringSlice(raw any) []string {
	out := []string{}
	if values, ok := raw.([]any); ok {
		for _, v := range values {
			if value, ok := v.(string); ok {
				out = append(out, value)
			}
		}
	}
	return out
}
func strValue(v any) string { value, _ := v.(string); return value }

func (a *API) resetUserPassword(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var req struct {
		NewPassword string `json:"new_password"`
	}
	if !a.decode(w, r, &req) {
		return
	}
	if len(req.NewPassword) < 12 || len(req.NewPassword) > 72 {
		a.fail(w, r, 400, "weak_password", "密码长度须为12至72字节")
		return
	}
	id := chi.URLParam(r, "id")
	if u, err := a.Store.User(r.Context(), id); err != nil {
		a.internal(w, r, err)
		return
	} else if u.Federated() {
		a.fail(w, r, 403, "forbidden", "请在外部身份源管理密码")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	tx, err := a.Store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(r.Context(), "UPDATE users SET password_hash=?,updated_at=UTC_TIMESTAMP(6) WHERE id=?", string(hash), id); err == nil {
		_, err = tx.ExecContext(r.Context(), "DELETE FROM sessions WHERE user_id=?", id)
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), "DELETE FROM api_tokens WHERE user_id=?", id)
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), "INSERT INTO audit_events(actor_id,action,resource_type,resource_id,request_id,detail,created_at) VALUES(?,'user.password_reset','user',?,'','{}',UTC_TIMESTAMP(6))", principal(r).User.ID, id)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]bool{"ok": true})
}

type batchResult struct {
	ID     string          `json:"id"`
	Status int             `json:"status"`
	Result json.RawMessage `json:"result"`
}

func (a *API) managementBatch(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var req struct {
		IDs       []string         `json:"ids"`
		Operation string           `json:"operation"`
		Data      map[string]any   `json:"data"`
		Domains   []map[string]any `json:"domains"`
	}
	if !a.decode(w, r, &req) {
		return
	}
	domains := chi.URLParam(r, "kind") == ""
	if len(req.IDs) > 200 || len(req.Domains) > 200 || len(req.IDs)+len(req.Domains) == 0 {
		a.fail(w, r, 400, "invalid_batch", "每次请选择1至200项")
		return
	}
	if req.Data == nil {
		req.Data = map[string]any{}
	}
	results := []batchResult{}
	failed := 0
	run := func(id, method, path string, body map[string]any) {
		out, err := a.mcpREST(r, method, strings.Split(path, "/"), nil, body)
		if err != nil {
			results = append(results, batchResult{ID: id, Status: 500, Result: json.RawMessage(`{"code":"internal_error"}`)})
			failed++
			return
		}
		if out.Code >= 400 {
			failed++
		}
		results = append(results, batchResult{ID: id, Status: out.Code, Result: out.Body.Bytes()})
	}
	if domains && req.Operation == "import" {
		for _, d := range req.Domains {
			run(strValue(d["name"]), "POST", "/domains", d)
		}
	} else {
		allowed := map[string]bool{"remark": true, "category": true, "delete": true, "refresh_expire": true, "notice": true, "hidden": true, "quicklogin": true}
		if domains && !allowed[req.Operation] {
			a.fail(w, r, 400, "invalid_operation", "未知域名批量动作")
			return
		}
		kind := chi.URLParam(r, "kind")
		if !domains {
			switch req.Operation {
			case "pause", "resume", "reset", "execute", "renew", "delete", "set_auto", "change_certificate":
			default:
				a.fail(w, r, 400, "invalid_operation", "未知对象批量动作")
				return
			}
		}
		seen := map[string]bool{}
		for _, id := range req.IDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			if !validResourceID(id) {
				results = append(results, batchResult{ID: id, Status: 400, Result: json.RawMessage(`{"code":"invalid_id"}`)})
				failed++
				continue
			}
			method, path, body := "PATCH", "/domains/"+id, req.Data
			if domains {
				switch req.Operation {
				case "delete":
					method = "DELETE"
				case "notice":
					method = "PUT"
					path += "/dates"
				case "refresh_expire":
					method = "POST"
					path += "/dates/refresh"
				}
			} else {
				path = "/objects/" + kind + "/" + id
				if req.Operation == "delete" {
					method = "DELETE"
				} else if req.Operation == "set_auto" || req.Operation == "change_certificate" {
					o, e := a.Store.Object(r.Context(), id)
					if e != nil || o.Kind != kind {
						results = append(results, batchResult{ID: id, Status: 404, Result: json.RawMessage(`{"code":"not_found"}`)})
						failed++
						continue
					}
					body = map[string]any{"version": o.Version, "data": req.Data}
				} else {
					method = "POST"
					path += "/actions/" + req.Operation
					body = map[string]any{}
				}
			}
			run(id, method, path, body)
		}
	}
	send(w, 200, map[string]any{"items": results, "failed": failed, "succeeded": len(results) - failed})
}
func validResourceID(id string) bool {
	return id != "" && id != "." && id != ".." && !strings.ContainsAny(id, "/?#%\\\x00")
}
