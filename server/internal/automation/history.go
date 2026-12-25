package automation

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

const historyJob = "dns_snapshot"
const defaultHistoryRetentionDays = 30

func init() {
	registerJobHandler(historyJob, (*Runner).captureHistory)
	registerSchedule((*Runner).scheduleHistory)
}

// HistoryPolicy is the durable opt-in for an account-bound full-zone scan.
type HistoryPolicy struct {
	OwnerID, DomainID, AccountID, BaselineID, LastError string
	Enabled, Notify, DoH                                bool
	IntervalHours, RetentionDays                        int
	Version                                             int64
	NextRunAt, MuteUntil                                *time.Time
}

// ReadHistoryPolicy returns the disabled defaults without writing on a GET.
func ReadHistoryPolicy(ctx context.Context, s *store.Store, d store.Domain) (HistoryPolicy, error) {
	p := HistoryPolicy{DomainID: d.ID, AccountID: d.AccountID, IntervalHours: 6, RetentionDays: defaultHistoryRetentionDays}
	err := s.DB.QueryRowContext(ctx, `SELECT owner_id,account_id,version,enabled,notify_enabled,doh_enabled,interval_hours,retention_days,mute_until,baseline_id,last_error,next_run_at FROM zone_history_policies WHERE domain_id=?`, d.ID).Scan(&p.OwnerID, &p.AccountID, &p.Version, &p.Enabled, &p.Notify, &p.DoH, &p.IntervalHours, &p.RetentionDays, &p.MuteUntil, &p.BaselineID, &p.LastError, &p.NextRunAt)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err == nil && p.AccountID != d.AccountID {
		return p, store.ErrConflict
	}
	return p, err
}

// EnsureHistoryPolicy initializes a disabled policy before the first mutation.
func EnsureHistoryPolicy(ctx context.Context, s *store.Store, d store.Domain, ownerID string) error {
	_, err := s.DB.ExecContext(ctx, "INSERT IGNORE INTO zone_history_policies(domain_id,account_id,owner_id) VALUES(?,?,?)", d.ID, d.AccountID, ownerID)
	return err
}

// FirstHistoryScan spreads new schedules over a five minute window.
func FirstHistoryScan(domainID string) time.Time {
	h := fnv.New32a()
	h.Write([]byte(domainID))
	return time.Now().UTC().Add(time.Duration(h.Sum32()%300) * time.Second)
}

type historyRequest struct {
	Version          int64  `json:"version"`
	AccountID        string `json:"account_id"`
	ProviderDomainID string `json:"provider_domain_id"`
	Periodic         bool   `json:"periodic"`
}

// QueueHistory submits a manual capture with the current full administrator identity.
func QueueHistory(ctx context.Context, s *store.Store, d store.Domain, p store.Principal) (store.Job, error) {
	if !p.Admin() || p.Token {
		return store.Job{}, store.ErrForbidden
	}
	if err := EnsureHistoryPolicy(ctx, s, d, p.User.ID); err != nil {
		return store.Job{}, err
	}
	policy, err := ReadHistoryPolicy(ctx, s, d)
	if err != nil {
		return store.Job{}, err
	}
	return queueHistory(ctx, s, d, p, policy, false)
}

func queueHistory(ctx context.Context, s *store.Store, d store.Domain, p store.Principal, policy HistoryPolicy, periodic bool) (store.Job, error) {
	payload, err := json.Marshal(historyRequest{Version: policy.Version, AccountID: d.AccountID, ProviderDomainID: d.ProviderDomainID, Periodic: periodic})
	if err != nil {
		return store.Job{}, err
	}
	j := store.Job{Kind: historyJob, OwnerID: p.User.ID, DomainID: d.ID, ResourceID: d.ID, Submission: store.Submission(p), Payload: payload}
	if periodic {
		// Save the occurrence before advancing the cursor, so a scheduler crash can
		// return to the same job without submitting a second capture.
		j.IdempotencyKey = fmt.Sprintf("history:%s:%d:%d", d.ID, policy.Version, policy.NextRunAt.UnixMicro())
		j.OccurrenceKey = j.IdempotencyKey
	}
	return s.CreateJob(ctx, j)
}

func (r *Runner) scheduleHistory(ctx context.Context) error {
	rows, err := r.Store.DB.QueryContext(ctx, `SELECT domain_id FROM zone_history_policies WHERE enabled=TRUE AND next_run_at<=UTC_TIMESTAMP(6) ORDER BY next_run_at LIMIT 16`)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	var first error
	for _, id := range ids {
		if e := r.scheduleHistoryDomain(ctx, id); e != nil && !errors.Is(e, store.ErrResourceBusy) && first == nil {
			first = e
		}
	}
	return first
}

func (r *Runner) scheduleHistoryDomain(ctx context.Context, id string) error {
	release, err := r.Store.LockResources(ctx, []string{"history-schedule:" + id})
	if err != nil {
		return err
	}
	defer release()
	d, err := r.Store.Domain(ctx, id)
	if err != nil {
		return err
	}
	p, err := ReadHistoryPolicy(ctx, r.Store, d)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if !p.Enabled || p.NextRunAt == nil || p.NextRunAt.After(now) {
		return nil
	}
	u, err := r.Store.User(ctx, p.OwnerID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	owner := store.Principal{User: u}
	if !u.Enabled || !owner.Admin() {
		_, err = r.Store.DB.ExecContext(ctx, "UPDATE zone_history_policies SET enabled=FALSE,next_run_at=NULL,last_error=?,version=version+1 WHERE domain_id=? AND version=?", "计划负责人已停用或失去管理员权限", id, p.Version)
		return err
	}
	_, err = queueHistory(ctx, r.Store, d, owner, p, true)
	next := p.NextRunAt.Add(time.Duration(p.IntervalHours) * time.Hour)
	if !next.After(now) {
		next = now.Add(time.Duration(p.IntervalHours) * time.Hour)
	}
	if errors.Is(err, store.ErrResourceBusy) || errors.Is(err, store.ErrResultUnknown) {
		next = now.Add(time.Minute)
	} else if err != nil {
		return err
	}
	_, err = r.Store.DB.ExecContext(ctx, `UPDATE zone_history_policies SET next_run_at=? WHERE domain_id=? AND version=? AND next_run_at=?`, next, id, p.Version, *p.NextRunAt)
	return err
}

func (r *Runner) historyAuthority(ctx context.Context, j store.Job) (store.Domain, HistoryPolicy, bool, error) {
	var req historyRequest
	var p HistoryPolicy
	var d store.Domain
	if j.Submission == nil || j.Submission.Token || j.Submission.DomainID != "" || j.DomainID == "" || j.ResourceID != j.DomainID || json.Unmarshal(j.Payload, &req) != nil {
		return d, p, false, store.ErrForbidden
	}
	if err := r.check(ctx, j); err != nil {
		return d, p, false, err
	}
	d, err := r.Store.Domain(ctx, j.DomainID)
	if err != nil {
		return d, p, false, err
	}
	p, err = ReadHistoryPolicy(ctx, r.Store, d)
	if err != nil {
		return d, p, false, err
	}
	if p.Version != req.Version || d.AccountID != req.AccountID || d.ProviderDomainID != req.ProviderDomainID || req.Periodic && (!p.Enabled || j.OwnerID != p.OwnerID) {
		return d, p, false, store.ErrConflict
	}
	var live int
	err = r.Store.DB.QueryRowContext(ctx, `SELECT 1 FROM jobs WHERE id=? AND state='running' AND cancel_requested=FALSE AND lease_owner=? AND fencing_token=? AND lease_until>UTC_TIMESTAMP(6)`, j.ID, j.LeaseOwner, j.FencingToken).Scan(&live)
	if errors.Is(err, sql.ErrNoRows) {
		err = store.ErrLeaseLost
	}
	return d, p, req.Periodic, err
}

func (r *Runner) captureHistory(ctx context.Context, j store.Job) (any, error) {
	d, p, periodic, err := r.historyAuthority(ctx, j)
	if err != nil {
		return nil, err
	}
	if len(j.Checkpoint) > 0 {
		// A worker may have exited after capture, while checking public DNS,
		// or even after committing the events but before completing its job.
		var id string
		if json.Unmarshal(j.Checkpoint, &id) != nil || id == "" {
			return nil, store.ErrConflict
		}
		snap, err := zoneplan.Load(ctx, r.Store, d.ID, id)
		if err != nil {
			return nil, err
		}
		return r.finishHistory(ctx, j, p, snap)
	}
	// Worker already holds dns-account. Defer an account's other captures rather
	// than sleeping with a lock or using one throttle per worker process.
	var recent int
	err = r.Store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM zone_history_policies WHERE account_id=? AND last_attempt_at>DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 10 SECOND)`, d.AccountID).Scan(&recent)
	if err != nil {
		return nil, err
	}
	if recent > 0 {
		return nil, &DeferredError{Err: errors.New("同一账户采集间隔至少 10 秒"), Until: time.Now().UTC().Add(10 * time.Second)}
	}
	if _, err = r.Store.DB.ExecContext(ctx, `UPDATE zone_history_policies SET last_attempt_at=UTC_TIMESTAMP(6) WHERE domain_id=? AND version=?`, d.ID, p.Version); err != nil {
		return nil, err
	}
	if err = pruneHistory(ctx, r.Store, p); err != nil {
		return nil, err
	}
	actor, err := r.principal(ctx, j)
	if err != nil {
		return nil, err
	}
	_, provider, err := r.provider(ctx, actor, d.ID, "dns:read")
	if err != nil {
		return nil, r.historyFailure(ctx, j, p, "无法读取解析账户配置", false)
	}
	source := "manual"
	if periodic {
		source = "scheduled"
	}
	snap, err := zoneplan.CaptureChecked(ctx, r.Store, d, provider, source, func(ctx context.Context) error {
		_, _, _, err := r.historyAuthority(ctx, j)
		return err
	})
	if err != nil {
		if errors.Is(err, zoneplan.ErrCapacity) {
			return nil, r.historyFailure(ctx, j, p, "快照容量不足，已暂停新增内容，请核对备份与保留策略", true)
		}
		return nil, r.historyFailure(ctx, j, p, "未能完整读取云端记录，保留上一次基线和事件", false)
	}
	if snap.Status != "complete" || snap.RecordCount == 0 {
		return nil, r.historyFailure(ctx, j, p, "采集结果为空或不完整，保留上一次基线和事件", false)
	}
	if err = r.Store.CheckpointJob(ctx, j, snap.ID); err != nil {
		return nil, err
	}
	return r.finishHistory(ctx, j, p, snap)
}

func (r *Runner) finishHistory(ctx context.Context, j store.Job, p HistoryPolicy, snap zoneplan.Snapshot) (any, error) {
	var applied int64
	if err := r.Store.DB.QueryRowContext(ctx, "SELECT last_generation FROM zone_history_policies WHERE domain_id=? AND version=?", j.DomainID, p.Version).Scan(&applied); err != nil {
		return nil, err
	}
	if applied > snap.Generation {
		return nil, store.ErrConflict
	}
	if applied < snap.Generation {
		if _, _, _, err := r.historyAuthority(ctx, j); err != nil {
			return nil, err
		}
		if err := r.recordHistory(ctx, j, p, snap, historyResolver{}); err != nil {
			return nil, err
		}
	}
	return map[string]any{"snapshot_id": snap.ID, "generation": snap.Generation, "record_count": snap.RecordCount}, nil
}

func pruneHistory(ctx context.Context, s *store.Store, p HistoryPolicy) error {
	cutoff := time.Now().UTC().AddDate(0, 0, -p.RetentionDays)
	// Preserve the last good non-empty capture even after an empty response.
	var latest int64
	if err := s.DB.QueryRowContext(ctx, `SELECT COALESCE(MAX(generation),0) FROM zone_snapshots WHERE domain_id=? AND account_id=? AND source<>'cluster' AND status='complete' AND record_count>0`, p.DomainID, p.AccountID).Scan(&latest); err != nil {
		return err
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM zone_history_alerts WHERE domain_id=? AND status<>'open' AND closed_at<? LIMIT 500`, p.DomainID, cutoff); err != nil {
		return err
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM zone_snapshots WHERE domain_id=? AND account_id=? AND generation<>? AND id<>? AND created_at<? AND status<>'collecting' AND source<>'cluster' AND NOT EXISTS (SELECT 1 FROM zone_snapshot_refs r WHERE r.snapshot_id=zone_snapshots.id) LIMIT 100`, p.DomainID, p.AccountID, latest, p.BaselineID, cutoff)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return zoneplan.Prune(ctx, s)
	}
	return nil
}
