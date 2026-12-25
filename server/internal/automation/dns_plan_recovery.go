package automation

import (
	"context"
	"encoding/json"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

var errNotRecoverable = &DNSPlanError{409, "not_recoverable", "此计划没有可恢复的项目，请重新采集"}

// DNSPlanRecoveryLocks supplies the same two account and policy locks used by
// the worker. The caller must re-read the task after acquiring these locks.
func DNSPlanRecoveryLocks(ctx context.Context, s *store.Store, p store.Principal, j store.Job) ([]string, error) {
	b, err := loadPlan(ctx, s, j.ResourceID)
	if err != nil {
		return nil, err
	}
	if j.Kind != applyKind || !b.matches(j) || b.access(ctx, s, p, true) != nil {
		return nil, store.ErrForbidden
	}
	return b.locks(), nil
}

func planRecoveryOptions(ctx context.Context, s *store.Store, p store.Principal, b savedPlan, j store.Job, items map[string]planItem) (retry, reconcile bool) {
	if j.Kind != applyKind || !b.matches(j) || b.Status != "claimed" || j.Total < 1 || j.Total != len(items) || b.access(ctx, s, p, true) != nil {
		return false, false
	}
	if j.State != "failed" && j.State != "partial" && j.State != "unknown" {
		return false, false
	}
	canWrite := true
	for _, item := range items {
		switch item.State {
		case "unknown":
			reconcile = true
		case "pending", "failed":
			retry = true
			canWrite = canWrite && b.enabled(item.Action)
		case "success":
		default:
			return false, false
		}
	}
	if b.verify(ctx, s) != nil {
		return false, false
	}
	// An interrupted reconciliation may have committed the final observation
	// before the summary update. Permit settling that job without a new write.
	if !retry && !reconcile {
		return false, true
	}
	if reconcile || j.State == "unknown" {
		return false, true
	}
	if j.CancelRequested || !canWrite || !time.Now().Before(b.Expires) {
		return false, false
	}
	runner := Runner{Store: s}
	return retry && runner.authorizeExecution(ctx, j) == nil, false
}

func recoveryState(ctx context.Context, s *store.Store, p store.Principal, j store.Job) (savedPlan, map[string]planItem, error) {
	b, err := loadPlan(ctx, s, j.ResourceID)
	if err != nil {
		return b, nil, err
	}
	if j.Kind != applyKind || !b.matches(j) || b.access(ctx, s, p, true) != nil {
		return b, nil, store.ErrForbidden
	}
	if b.Status != "claimed" || j.State != "failed" && j.State != "partial" && j.State != "unknown" {
		return b, nil, errNotRecoverable
	}
	if err = b.verify(ctx, s); err != nil {
		return b, nil, err
	}
	var q DNSPlanApply
	if json.Unmarshal(j.Payload, &q) != nil || q.Version != b.Version || len(q.Keys) == 0 || len(q.Keys) != j.Total || !q.Confirm {
		return b, nil, errPlanChanged
	}
	items, err := readPlanItems(ctx, s, b.ID)
	if err != nil {
		return b, nil, err
	}
	if len(items) != j.Total {
		return b, nil, errPlanChanged
	}
	checked := map[string]bool{}
	for _, key := range q.Keys {
		it, ok := items[key]
		if !ok || checked[key] || it.Index < 0 || it.Index >= j.Total || it.Action != "create" && !q.ConfirmRisk {
			return b, nil, errPlanChanged
		}
		checked[key] = true
	}
	return b, items, nil
}

// ValidateDNSPlanRetry verifies the original authority and immutable selection
// under the recovery locks. The worker still re-reads both zones before writing.
func ValidateDNSPlanRetry(ctx context.Context, s *store.Store, p store.Principal, j store.Job) error {
	b, items, err := recoveryState(ctx, s, p, j)
	if err != nil {
		return err
	}
	if j.State == "unknown" {
		return errPlanPending
	}
	keys := map[string]bool{}
	for key, it := range items {
		switch it.State {
		case "unknown":
			return errPlanPending
		case "failed", "pending":
			keys[key] = true
		case "success":
		default:
			return errPlanChanged
		}
	}
	if j.CancelRequested || len(keys) == 0 {
		return errNotRecoverable
	}
	if !time.Now().Before(b.Expires) {
		return errPlanExpired
	}
	for key := range keys {
		if !b.enabled(items[key].Action) {
			return errPlanDisabled
		}
	}
	runner := Runner{Store: s}
	if err = runner.authorizeExecution(ctx, j); err != nil {
		return store.ErrForbidden
	}
	if err = planOverlap(ctx, s, b, keys); err != nil {
		return err
	}
	_, err = b.view(ctx, s)
	return err
}

// ReconcileDNSPlan observes outstanding writes without sending a mutation. It
// remains available after expiry or a write shutdown, with both grants checked.
// The caller holds the job and DNSPlanRecoveryLocks for the entire observation.
func (r *Runner) ReconcileDNSPlan(ctx context.Context, p store.Principal, j store.Job) error {
	s := r.Store
	b, items, err := recoveryState(ctx, s, p, j)
	if err != nil {
		return err
	}
	if _, allowed := planRecoveryOptions(ctx, s, p, b, j, items); !allowed {
		return errNotRecoverable
	}
	v, err := b.view(ctx, s)
	if err != nil {
		return err
	}
	stats, _ := planState(items)
	if stats["unknown"] > 0 {
		d, provider, e := r.provider(ctx, p, b.TargetDomainID, "dns:read")
		if e != nil {
			return errPlanChanged
		}
		rows, e := zoneplan.Read(ctx, d, provider)
		if e != nil {
			return &DNSPlanError{409, "plan_unresolved", "平台观测不完整，保留原有未决项"}
		}
		for key, it := range items {
			if it.State != "unknown" {
				continue
			}
			if err = b.access(ctx, s, p, true); err != nil {
				return err
			}
			if err = observePlanItem(ctx, s, j, v, &it, rows, true); err != nil {
				return err
			}
			items[key] = it
		}
	}
	stats, state := planState(items)
	code, message := "", ""
	switch {
	case stats["unknown"] > 0:
		code, message = "result_unknown", "平台结果仍无法确认，禁止重发"
	case j.CancelRequested && stats["pending"] > 0:
		state, code, message = "cancelled", "cancelled", "已核对在途项，未发送的项目保持取消"
	case state == "partial":
		code, message = "partial_failure", "已完成核对，部分记录尚未写入"
	case state == "failed":
		code, message = "execution_failed", "部分记录尚未提交，请检查后重试"
	}
	cipher, err := s.Encrypt("job-result:"+j.ID, stats)
	if err != nil {
		return err
	}
	result, err := s.DB.ExecContext(ctx, "UPDATE jobs SET state=?,result_ciphertext=?,error_code=?,error_message=?,updated_at=UTC_TIMESTAMP(6) WHERE id=? AND state=? AND fencing_token=?", state, cipher, code, message, j.ID, j.State, j.FencingToken)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return errPlanChanged
	}
	return s.Audit(ctx, p.User.ID, "dns_plan.reconcile", "dns-plan", b.ID, j.DomainID, "", map[string]any{"job_id": j.ID, "state": state, "counts": stats})
}
