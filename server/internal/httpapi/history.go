package httpapi

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func init() {
	registerFeatureRoutes(func(a *API, r chi.Router) {
		r.Get("/domains/{id}/snapshots", a.listDomainSnapshots)
		r.Get("/domains/{id}/snapshots/diff", a.diffDomainSnapshots)
		r.Post("/domains/{id}/snapshots", a.captureDomainSnapshot)
		r.Post("/domains/{id}/snapshots/policy", a.setSnapshotPolicy)
		r.Post("/domains/{id}/baselines", a.acceptSnapshotBaseline)
		r.Post("/domains/{id}/snapshots/ignore", a.ignoreSnapshotAlert)
	})
}

// SnapshotTimeline contains metadata only. Full historical values are not exported.
type SnapshotTimeline struct {
	Items      []HistorySnapshot          `json:"items"`
	Pagination map[string]int             `json:"pagination"`
	Policy     SnapshotPolicy             `json:"policy"`
	Alerts     []automation.SnapshotAlert `json:"alerts"`
	CanManage  bool                       `json:"can_manage"`
	CanRestore bool                       `json:"can_restore"`
	LatestID   string                     `json:"latest_id"`
}

// HistorySnapshot is a single historical capture header.
type HistorySnapshot struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	Status      string `json:"status"`
	Generation  int64  `json:"generation"`
	PageCount   int    `json:"page_count"`
	RecordCount int    `json:"record_count"`
	SizeBytes   int64  `json:"size_bytes"`
	CreatedAt   string `json:"created_at"`
	CompletedAt string `json:"completed_at"`
}

// SnapshotPolicyInput updates the observed version of the scheduling policy.
type SnapshotPolicyInput struct {
	Version       int64  `json:"version"`
	Enabled       bool   `json:"enabled"`
	Notify        bool   `json:"notify"`
	DoH           bool   `json:"doh"`
	IntervalHours int    `json:"interval_hours"`
	RetentionDays int    `json:"retention_days"`
	MuteUntil     string `json:"mute_until"`
}

// SnapshotPolicy includes read-only baseline and schedule metadata.
type SnapshotPolicy struct {
	Version       int64  `json:"version"`
	Enabled       bool   `json:"enabled"`
	Notify        bool   `json:"notify"`
	DoH           bool   `json:"doh"`
	IntervalHours int    `json:"interval_hours"`
	RetentionDays int    `json:"retention_days"`
	MuteUntil     string `json:"mute_until"`
	BaselineID    string `json:"baseline_id"`
	LastError     string `json:"last_error"`
	NextRunAt     string `json:"next_run_at"`
}

// SnapshotBaselineInput pins the current complete generation without DNS writes.
type SnapshotBaselineInput struct {
	Version    int64  `json:"version"`
	SnapshotID string `json:"snapshot_id"`
	Generation int64  `json:"generation"`
}

// SnapshotIgnoreInput mutes an open change until a fixed time, or clears its mute.
type SnapshotIgnoreInput struct {
	AlertID string `json:"alert_id"`
	Until   string `json:"until"`
}

// SnapshotDiffPage contains redacted differences between two complete captures.
type SnapshotDiffPage struct {
	Items      []automation.SnapshotDiff `json:"items"`
	Pagination map[string]int            `json:"pagination"`
}

func (a *API) historyDomain(w http.ResponseWriter, r *http.Request) (store.Domain, bool) {
	id, p := chi.URLParam(r, "id"), principal(r)
	if p.DomainID != "" || !p.AllowsScope("dns:read") || r.Method != http.MethodGet && (!p.Admin() || p.Token) {
		a.fail(w, r, 403, "forbidden", "没有该域名的快照权限")
		return store.Domain{}, false
	}
	if !a.authorizeDomain(w, r, id, "dns:read") {
		return store.Domain{}, false
	}
	d, err := a.Store.Domain(r.Context(), id)
	if err != nil {
		a.internal(w, r, err)
		return d, false
	}
	return d, true
}

func historyTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
func historyBounds(r *http.Request, total int) (int, int) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
	if size < 1 {
		size = 20
	}
	size = min(size, 100)
	start := min((min(max(page, 1), 1000000)-1)*size, total)
	return start, min(start+size, total)
}

func (a *API) listDomainSnapshots(w http.ResponseWriter, r *http.Request) {
	d, ok := a.historyDomain(w, r)
	if !ok {
		return
	}
	ctx, p := r.Context(), principal(r)
	policy, err := automation.ReadHistoryPolicy(ctx, a.Store, d)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	result := SnapshotTimeline{Items: []HistorySnapshot{}, CanManage: p.Admin() && !p.Token, Policy: SnapshotPolicy{Version: policy.Version, Enabled: policy.Enabled, Notify: policy.Notify, DoH: policy.DoH, IntervalHours: policy.IntervalHours, RetentionDays: policy.RetentionDays, MuteUntil: historyTime(policy.MuteUntil), BaselineID: policy.BaselineID, NextRunAt: historyTime(policy.NextRunAt), LastError: policy.LastError}}
	result.CanRestore, err = a.Store.CanDomain(ctx, p, d.ID, "dns:write")
	if err != nil {
		a.internal(w, r, err)
		return
	}
	result.Alerts, err = automation.HistoryAlerts(ctx, a.Store, d.ID)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	const filter = ` FROM zone_snapshots WHERE domain_id=? AND account_id=? AND source<>'cluster'`
	err = a.Store.DB.QueryRowContext(ctx, "SELECT id"+filter+" AND status='complete' ORDER BY generation DESC LIMIT 1", d.ID, d.AccountID).Scan(&result.LatestID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internal(w, r, err)
		return
	}
	var total int
	err = a.Store.DB.QueryRowContext(ctx, "SELECT COUNT(*)"+filter, d.ID, d.AccountID).Scan(&total)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	result.Pagination = map[string]int{"total": total}
	start, end := historyBounds(r, total)
	rows, err := a.Store.DB.QueryContext(ctx, "SELECT id,source,status,generation,page_count,record_count,size_bytes,created_at,completed_at"+filter+" ORDER BY generation DESC LIMIT ? OFFSET ?", d.ID, d.AccountID, end-start, start)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var item HistorySnapshot
		var created, completed *time.Time
		err = rows.Scan(&item.ID, &item.Source, &item.Status, &item.Generation, &item.PageCount, &item.RecordCount, &item.SizeBytes, &created, &completed)
		if err != nil {
			a.internal(w, r, err)
			return
		}
		item.CreatedAt = historyTime(created)
		item.CompletedAt = historyTime(completed)
		result.Items = append(result.Items, item)
	}
	if err = rows.Err(); err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, result)
}

func (a *API) diffDomainSnapshots(w http.ResponseWriter, r *http.Request) {
	d, ok := a.historyDomain(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	from, err := zoneplan.Load(ctx, a.Store, d.ID, q.Get("from"))
	if err != nil || from.Source == "cluster" {
		a.fail(w, r, 422, "invalid_snapshot", "请选择本域的完整历史快照")
		return
	}
	to, err := zoneplan.Load(ctx, a.Store, d.ID, q.Get("to"))
	if err != nil || to.Source == "cluster" {
		a.fail(w, r, 422, "invalid_snapshot", "请选择本域的完整历史快照")
		return
	}
	items, err := automation.HistoryDiff(ctx, a.Store, from, to)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	start, end := historyBounds(r, len(items))
	send(w, 200, SnapshotDiffPage{Items: items[start:end], Pagination: map[string]int{"total": len(items)}})
}

func (a *API) captureDomainSnapshot(w http.ResponseWriter, r *http.Request) {
	d, ok := a.historyDomain(w, r)
	if !ok {
		return
	}
	if r.ContentLength != 0 && !a.decode(w, r, &struct{}{}) {
		return
	}
	job, err := automation.QueueHistory(r.Context(), a.Store, d, principal(r))
	if errors.Is(err, store.ErrResourceBusy) || errors.Is(err, store.ErrResultUnknown) {
		a.fail(w, r, 409, "snapshot_busy", "本域已有采集任务，请稍后查看")
		return
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 202, map[string]string{"job_id": job.ID})
}

func historyDeadline(raw string) (*time.Time, bool) {
	if raw == "" {
		return nil, true
	}
	t, err := time.Parse(time.RFC3339, raw)
	now := time.Now().UTC()
	if err != nil || !t.After(now) || t.After(now.Add(30*24*time.Hour)) {
		return nil, false
	}
	return &t, true
}

func (a *API) historyUpdate(w http.ResponseWriter, r *http.Request, d store.Domain, action string, detail any, update func(*database.Tx) error) {
	ctx := r.Context()
	actor := principal(r).User.ID
	if err := automation.EnsureHistoryPolicy(ctx, a.Store, d, actor); err != nil {
		a.internal(w, r, err)
		return
	}
	tx, err := a.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	defer tx.Rollback()
	if err = update(tx); errors.Is(err, store.ErrConflict) || errors.Is(err, sql.ErrNoRows) {
		a.fail(w, r, 409, "snapshot_changed", "快照、告警或策略已变化，请刷新后重试")
		return
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	payload, err := json.Marshal(detail)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events(actor_id,action,resource_type,resource_id,domain_id,request_id,detail,created_at) VALUES(?,?,'snapshot',?,?,?,?,UTC_TIMESTAMP(6))`, actor, action, d.ID, d.ID, middleware.GetReqID(ctx), payload)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]bool{"ok": true})
}

func historyVersionCheck(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return store.ErrConflict
	}
	return err
}

func (a *API) setSnapshotPolicy(w http.ResponseWriter, r *http.Request) {
	d, ok := a.historyDomain(w, r)
	if !ok {
		return
	}
	var in SnapshotPolicyInput
	if !a.decode(w, r, &in) {
		return
	}
	mute, valid := historyDeadline(in.MuteUntil)
	if !valid || in.IntervalHours < 1 || in.IntervalHours > 168 || in.RetentionDays < 1 || in.RetentionDays > 3650 || in.Version < 0 {
		a.fail(w, r, 422, "invalid_snapshot", "采集间隔为 1 至 168 小时，保留 1 至 3650 天，静默最多 30 天")
		return
	}
	var next *time.Time
	if in.Enabled {
		t := automation.FirstHistoryScan(d.ID)
		next = &t
	}
	a.historyUpdate(w, r, d, "snapshot.policy", in, func(tx *database.Tx) error {
		return historyVersionCheck(tx.ExecContext(r.Context(), `UPDATE zone_history_policies SET owner_id=?,enabled=?,notify_enabled=?,doh_enabled=?,interval_hours=?,retention_days=?,mute_until=?,next_run_at=?,version=version+1 WHERE domain_id=? AND account_id=? AND version=?`, principal(r).User.ID, in.Enabled, in.Notify, in.DoH, in.IntervalHours, in.RetentionDays, mute, next, d.ID, d.AccountID, in.Version))
	})
}

func (a *API) acceptSnapshotBaseline(w http.ResponseWriter, r *http.Request) {
	d, ok := a.historyDomain(w, r)
	if !ok {
		return
	}
	var in SnapshotBaselineInput
	if !a.decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	snap, err := zoneplan.Load(ctx, a.Store, d.ID, in.SnapshotID)
	if err != nil || snap.Source == "cluster" || snap.RecordCount == 0 {
		a.fail(w, r, 422, "invalid_snapshot", "仅可接受本域完整且非空的快照")
		return
	}
	if snap.Generation != in.Generation {
		a.fail(w, r, 409, "snapshot_changed", "快照代次已变化，请刷新后重试")
		return
	}
	a.historyUpdate(w, r, d, "snapshot.baseline", in, func(tx *database.Tx) error {
		var latest string
		err := tx.QueryRowContext(ctx, `SELECT id FROM zone_snapshots WHERE domain_id=? AND account_id=? AND source<>'cluster' AND status='complete' ORDER BY generation DESC LIMIT 1 FOR UPDATE`, d.ID, d.AccountID).Scan(&latest)
		if err != nil {
			return err
		}
		if latest != in.SnapshotID {
			return store.ErrConflict
		}
		err = historyVersionCheck(tx.ExecContext(ctx, `UPDATE zone_history_policies SET baseline_id=?,version=version+1 WHERE domain_id=? AND account_id=? AND version=?`, latest, d.ID, d.AccountID, in.Version))
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM zone_snapshot_refs WHERE (ref_type='history_base' AND ref_id=?) OR (ref_type='history_open' AND ref_id IN (SELECT id FROM zone_history_alerts WHERE domain_id=? AND status='open'))`, d.ID, d.ID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE zone_history_alerts SET status='accepted',closed_at=UTC_TIMESTAMP(6) WHERE domain_id=? AND status='open'`, d.ID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO zone_snapshot_refs(snapshot_id,ref_type,ref_id) VALUES(?,'history_base',?)`, latest, d.ID)
		return err
	})
}

func (a *API) ignoreSnapshotAlert(w http.ResponseWriter, r *http.Request) {
	d, ok := a.historyDomain(w, r)
	if !ok {
		return
	}
	var in SnapshotIgnoreInput
	if !a.decode(w, r, &in) {
		return
	}
	until, valid := historyDeadline(in.Until)
	if !valid || len(in.AlertID) != 32 {
		a.fail(w, r, 422, "invalid_snapshot", "请选择未恢复告警，忽略截止时间须在未来 30 天内")
		return
	}
	a.historyUpdate(w, r, d, "snapshot.ignore", in, func(tx *database.Tx) error {
		var id string
		err := tx.QueryRowContext(r.Context(), `SELECT id FROM zone_history_alerts WHERE id=? AND domain_id=? AND status='open' FOR UPDATE`, in.AlertID, d.ID).Scan(&id)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(r.Context(), `UPDATE zone_history_alerts SET ignore_until=? WHERE id=? AND domain_id=? AND status='open'`, until, id, d.ID)
		return err
	})
}
