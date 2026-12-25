package automation

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

type planItem struct {
	Index              int
	Key, Action, State string
	Before             []dns.Record
	Desired            dns.Record
	Receipt            dns.Record
	Ack, Owned         bool
	Observed           []dns.Record
}

// DNSPlanImpact supplies the complete target and only the checked changes to
// the shared batch risk guard. It is never serialized into an HTTP response.
type DNSPlanImpact struct {
	Target   store.Domain
	Snapshot []dns.Record
	Changes  []DNSPlanChange
	JobID    string
}

// DNSPlanChange is one projected, validated write for the risk guard.
type DNSPlanChange struct {
	Operation     string
	Before, After *dns.Record
}

func readPlanItems(ctx context.Context, s *store.Store, id string) (map[string]planItem, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT group_key,state,data_ciphertext FROM dns_plan_items WHERE plan_id=?", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]planItem)
	for rows.Next() {
		var key, state, enc string
		var item planItem
		if err = rows.Scan(&key, &state, &enc); err != nil {
			return nil, err
		}
		if err = s.Decrypt("dns-plan-item:"+id+":"+key, enc, &item); err != nil {
			return nil, err
		}
		if item.Key != key || item.State != state {
			return nil, errPlanChanged
		}
		result[key] = item
	}
	return result, rows.Err()
}
func equalPlanRows(a, b []dns.Record) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Version != b[i].Version || dns.RecordVersion(a[i]) != dns.RecordVersion(b[i]) {
			return false
		}
	}
	return true
}

// KnownDNSChange requires an attributable receipt and exact post-write values
// and versions within the two historical observations, not just a matching key.
func KnownDNSChange(ctx context.Context, s *store.Store, domainID, groupKey string, current []dns.Record, since, until time.Time) (bool, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT i.plan_id,i.data_ciphertext FROM dns_plan_items i JOIN dns_plans p ON p.id=i.plan_id WHERE p.target_domain_id=? AND i.group_key=? AND i.state='success' AND i.updated_at>=? AND i.updated_at<=? ORDER BY i.updated_at DESC", domainID, groupKey, since, until)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	if rows.Next() {
		var id, enc string
		var item planItem
		if err = rows.Scan(&id, &enc); err != nil {
			return false, err
		}
		if err = s.Decrypt("dns-plan-item:"+id+":"+groupKey, enc, &item); err != nil {
			return false, err
		}
		return item.Owned && item.State == "success" && equalPlanRows(item.Observed, current), nil
	}
	return false, rows.Err()
}
func planOverlap(ctx context.Context, s *store.Store, b savedPlan, keys map[string]bool) error {
	rows, err := s.DB.QueryContext(ctx, "SELECT i.group_key,i.state FROM dns_plan_items i JOIN dns_plans p ON p.id=i.plan_id LEFT JOIN jobs j ON j.id=p.apply_job_id WHERE p.target_domain_id=? AND p.id<>? AND (i.state='unknown' OR j.state IN ('queued','running','retry'))", b.TargetDomainID, b.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key, state string
		if err = rows.Scan(&key, &state); err != nil {
			return err
		}
		if keys[key] {
			return errPlanPending
		}
	}
	return rows.Err()
}
func findAccepted(ctx context.Context, s *store.Store, requestKey, hash string) (DNSPlanAccepted, error) {
	var a DNSPlanAccepted
	var actual string
	err := s.DB.QueryRowContext(ctx, "SELECT id,apply_job_id,request_hash FROM dns_plans WHERE request_key=?", requestKey).Scan(&a.PlanID, &a.JobID, &actual)
	if err == nil && actual != hash {
		return DNSPlanAccepted{}, errPlanClaimed
	}
	return a, err
}

// SubmitDNSPlan validates selection, checks risk and atomically reserves the
// immutable revision with its encrypted per-group intents and worker submission.
func SubmitDNSPlan(ctx context.Context, s *store.Store, p store.Principal, id string, q DNSPlanApply, guard func(*database.Tx, DNSPlanImpact) error) (DNSPlanAccepted, error) {
	var a DNSPlanAccepted
	b, err := loadPlan(ctx, s, id)
	if err != nil {
		return a, err
	}
	if err = b.access(ctx, s, p, true); err != nil {
		return a, err
	}
	if len(q.Keys) == 0 || len(q.Keys) > 10000 || len(q.IdempotencyKey) > 128 || strings.TrimSpace(q.IdempotencyKey) == "" {
		return a, errSelection
	}
	if !q.Confirm || guard == nil {
		return a, errPlanConfirm
	}
	q.Keys = slices.Sorted(slices.Values(q.Keys))
	keys := map[string]bool{}
	for _, key := range q.Keys {
		if len(key) != 64 || keys[key] {
			return a, errSelection
		}
		keys[key] = true
	}
	// The risk proof expires and is validated separately by guard on the first
	// enqueue only. A lost HTTP response must not require a second challenge.
	q.RiskConfirmation = ""
	requestKey := planHash([]string{p.User.ID, q.IdempotencyKey})
	hash := planHash([]any{id, q, store.Submission(p)})
	if existing, e := findAccepted(ctx, s, requestKey, hash); !errors.Is(e, sql.ErrNoRows) {
		return existing, e
	}
	// A simultaneous double-click may still hold the submission lock. Wait only
	// for that short transaction, then return the existing ID on a matching replay.
	release, err := s.LockDB.Lock(ctx, b.locks(), 2*time.Second)
	if err != nil {
		if existing, e := findAccepted(ctx, s, requestKey, hash); !errors.Is(e, sql.ErrNoRows) {
			return existing, e
		}
		return a, store.ErrResourceBusy
	}
	defer release()
	if existing, e := findAccepted(ctx, s, requestKey, hash); !errors.Is(e, sql.ErrNoRows) {
		return existing, e
	}
	if b, err = loadPlan(ctx, s, id); err != nil {
		return a, err
	}
	if err = b.access(ctx, s, p, true); err != nil {
		return a, err
	}
	if b.Status == "claimed" {
		return a, errPlanClaimed
	}
	if b.Status != "ready" || q.Version == "" || q.Version != b.Version {
		return a, errPlanChanged
	}
	if time.Now().After(b.Expires) {
		return a, errPlanExpired
	}
	if err = b.verify(ctx, s); err != nil {
		return a, err
	}
	preview, err := s.Job(ctx, b.JobID)
	if err != nil || preview.State != "succeeded" {
		return a, errPlanChanged
	}
	if err = planOverlap(ctx, s, b, keys); err != nil {
		return a, err
	}
	view, err := b.view(ctx, s)
	if err != nil {
		return a, err
	}
	d, err := s.Domain(ctx, b.TargetDomainID)
	if err != nil {
		return a, err
	}
	a.PlanID = id
	if a.JobID, err = store.ID(); err != nil {
		return a, err
	}
	impact := DNSPlanImpact{Target: d, Snapshot: view.dst.Records, JobID: a.JobID}
	items := make([]planItem, 0, len(keys))
	for _, g := range view.diff {
		if !keys[g.Key] {
			continue
		}
		operation, _ := view.action(g)
		if operation == "skip" {
			return a, errSelection
		}
		if !b.enabled(operation) {
			return a, errPlanDisabled
		}
		if operation != "create" && !q.ConfirmRisk {
			return a, errPlanConfirm
		}
		it := planItem{Index: len(items), Key: g.Key, Action: operation, State: "pending", Before: g.Target}
		change := DNSPlanChange{Operation: operation}
		if len(g.Target) > 0 {
			change.Before = &g.Target[0]
		}
		if operation != "delete" {
			it.Desired, err = zoneplan.ForTarget(g.Source[0], view.src, view.dst)
			if err != nil {
				return a, errSelection
			}
			if operation == "update" {
				it.Desired.ID = g.Target[0].ID
				it.Desired.Version = dns.RecordVersion(g.Target[0])
			}
			change.After = &it.Desired
		}
		if b.Mode == "cluster" && (clusterCheckChange == nil || clusterConfirmChange == nil || clusterCheckChange(ctx, s, d.ID, b.ClusterID, b.ClusterVersion, b.SourceSnapshotID, g, view.dst.Records) != nil) {
			return a, errPlanChanged
		}
		impact.Changes = append(impact.Changes, change)
		items = append(items, it)
	}
	if len(items) != len(keys) {
		return a, errSelection
	}
	payload, err := json.Marshal(q)
	if err != nil {
		return a, err
	}
	job := store.Job{ID: a.JobID, OwnerID: p.User.ID, Kind: applyKind, ResourceID: id, DomainID: d.ID, Payload: payload, Submission: store.Submission(p), MaxAttempts: 1, Total: len(items), IdempotencyKey: "dns-plan:" + requestKey}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return a, err
	}
	defer tx.Rollback()
	if err = guard(tx, impact); err != nil {
		return a, err
	}
	result, err := tx.ExecContext(ctx, "UPDATE dns_plans SET status='claimed',apply_job_id=?,request_key=?,request_hash=? WHERE id=? AND version=? AND status='ready' AND expires_at>UTC_TIMESTAMP(6)", a.JobID, requestKey, hash, id, q.Version)
	if store.IsDuplicate(err) {
		return a, errPlanClaimed
	}
	if err != nil {
		return a, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return a, errPlanClaimed
	}
	if err = s.InsertJobTx(ctx, tx, job); err != nil {
		return a, err
	}
	for _, item := range items {
		enc, e := s.Encrypt("dns-plan-item:"+id+":"+item.Key, item)
		if e != nil {
			return a, e
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO dns_plan_items(plan_id,group_key,state,data_ciphertext,updated_at) VALUES(?,?,?, ?,UTC_TIMESTAMP(6))", id, item.Key, item.State, enc); err != nil {
			return a, err
		}
	}
	if err = s.AuditTx(ctx, tx, p.User.ID, "dns_plan.apply", "dns-plan", id, d.ID, "", map[string]any{"job_id": a.JobID, "groups": len(items), "version": q.Version}); err != nil {
		return a, err
	}
	if err = tx.Commit(); err != nil {
		return a, err
	}
	return a, nil
}
