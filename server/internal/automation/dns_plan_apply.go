package automation

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

// An unknown intent commits with its public progress row before the network
// call. Reconciliation can change only an unresolved item, never reissue it.
func savePlanItem(ctx context.Context, s *store.Store, j store.Job, it planItem, public, message string, reconcile bool) error {
	enc, err := s.Encrypt("dns-plan-item:"+j.ResourceID+":"+it.Key, it)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if reconcile {
		var id string
		if err = tx.QueryRowContext(ctx, "SELECT id FROM jobs WHERE id=? AND fencing_token=? AND state IN ('unknown','partial','failed') FOR UPDATE", j.ID, j.FencingToken).Scan(&id); err != nil {
			return err
		}
	} else if err = lockPlanJob(ctx, tx, j, public != "running"); err != nil {
		return err
	}
	allowed := "state='unknown'"
	if public == "running" {
		allowed = "state IN ('pending','failed')"
	}
	result, err := tx.ExecContext(ctx, "UPDATE dns_plan_items SET data_ciphertext=?,state=?,updated_at=UTC_TIMESTAMP(6) WHERE plan_id=? AND group_key=? AND "+allowed, enc, it.State, j.ResourceID, it.Key)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return errPlanChanged
	}
	detail, _ := json.Marshal(map[string]string{"message": message, "operation": it.Action, "group_key": it.Key})
	if err = s.PutJobItemTx(ctx, tx, j, store.JobItem{Index: it.Index, ResourceID: it.Key, State: public, Detail: detail}); err != nil {
		return err
	}
	return tx.Commit()
}
func planGroup(rows []dns.Record, b savedPlan, key string) ([]dns.Record, error) {
	var selected []dns.Record
	for _, row := range rows {
		k, err := zoneplan.GroupKey(row, b.Zone, b.TargetProvider)
		if err != nil {
			return nil, errPlanChanged
		}
		if k == key {
			selected = append(selected, row)
		}
	}
	return selected, nil
}
func planState(items map[string]planItem) (map[string]int, string) {
	stats := map[string]int{"success": 0, "unknown": 0, "failed": 0, "pending": 0}
	for _, it := range items {
		stats[it.State]++
	}
	switch {
	case stats["success"] == len(items):
		return stats, "succeeded"
	case stats["success"] > 0:
		return stats, "partial"
	case stats["unknown"] > 0:
		return stats, "unknown"
	default:
		return stats, "failed"
	}
}
func planResult(items map[string]planItem, err error) (any, error) {
	stats, state := planState(items)
	if errors.Is(err, store.ErrLeaseLost) || errors.Is(err, store.ErrCancelled) || errors.Is(err, context.Canceled) {
		return stats, err
	}
	switch state {
	case "partial":
		msg := "部分记录已写入，请检查未完成项"
		if stats["unknown"] > 0 {
			msg = "部分记录已写入，仍有结果待核对"
		}
		return stats, &PartialError{Message: msg}
	case "unknown":
		return stats, &UnknownError{Message: "外部结果未知，只能先核对，不能重发"}
	case "failed":
		if err == nil {
			err = errors.New("服务商已拒绝写入，请检查后重试")
		}
	}
	return stats, err
}
func (b savedPlan) validateWrite(ctx context.Context, r *Runner, j store.Job, it planItem) error {
	if err := r.check(ctx, j); err != nil {
		return err
	}
	if !b.enabled(it.Action) {
		return errPlanDisabled
	}
	if !time.Now().Before(b.Expires) {
		return errPlanExpired
	}
	var n int
	if err := r.Store.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE id=? AND state='running' AND cancel_requested=FALSE AND lease_owner=? AND fencing_token=? AND lease_until>UTC_TIMESTAMP(6)", j.ID, j.LeaseOwner, j.FencingToken).Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return store.ErrLeaseLost
	}
	return nil
}
func expectedTarget(v planView, items map[string]planItem) ([]dns.Record, error) {
	expected := make([]dns.Record, 0, len(v.dst.Records)+len(items))
	for _, row := range v.dst.Records {
		key, err := zoneplan.GroupKey(row, v.Zone, v.TargetProvider)
		if err != nil {
			return nil, errPlanChanged
		}
		if items[key].State != "success" {
			expected = append(expected, row)
		}
	}
	for _, it := range items {
		if it.State == "success" {
			expected = append(expected, it.Observed...)
		}
	}
	slices.SortFunc(expected, func(a, b dns.Record) int { return strings.Compare(a.ID, b.ID) })
	return expected, nil
}
func matchesPlanDesired(v planView, it planItem, rows []dns.Record) bool {
	if it.Action == "delete" {
		return len(rows) == 0
	}
	if len(rows) != 1 || rows[0].ID == "" || it.Receipt.ID != "" && it.Receipt.ID != rows[0].ID || it.Action == "update" && it.Before[0].ID != rows[0].ID {
		return false
	}
	desired, current := v.dst, v.dst
	desired.Records = []dns.Record{it.Desired}
	current.Records = rows
	diff, err := zoneplan.Compare(desired, current)
	return err == nil && len(diff) == 1 && diff[0].Key == it.Key && diff[0].Kind == "same" && rows[0].Remark == it.Desired.Remark
}
func observePlanItem(ctx context.Context, s *store.Store, j store.Job, v planView, it *planItem, rows []dns.Record, reconcile bool) error {
	group, err := planGroup(rows, v.savedPlan, it.Key)
	if err != nil {
		return err
	}
	updated := *it
	updated.Observed = group
	state, message := "unknown", "未能唯一确认写入，禁止重发"
	if matchesPlanDesired(v, *it, group) {
		updated.State = "success"
		updated.Owned = it.Ack && (it.Action == "delete" || it.Receipt.ID != "" && it.Receipt.ID == group[0].ID)
		state, message = "succeeded", "平台回执与写后观测一致"
		if !updated.Owned {
			message = "只读核对已匹配，缺少可靠归属，禁止自动回退"
		}
	}
	if err = savePlanItem(ctx, s, j, updated, state, message, reconcile); err != nil {
		return err
	}
	*it = updated
	return nil
}
func definitiveRejection(err error) bool {
	var remote *dns.RemoteError
	var partial *dns.PartialWriteError
	if errors.As(err, &partial) {
		return false
	}
	return errors.Is(err, dns.ErrConflict) || errors.As(err, &remote) && !remote.UnknownResult && remote.Status >= 400 && remote.Status < 500 && remote.Status != 408
}
func (r *Runner) sendPlanItem(ctx context.Context, j store.Job, v planView, g zoneplan.DiffGroup, it *planItem, d store.Domain, provider dns.Provider, current []dns.Record) error {
	if v.Mode == "cluster" {
		if clusterCheckChange == nil || clusterConfirmChange == nil || clusterCheckChange(ctx, r.Store, d.ID, v.ClusterID, v.ClusterVersion, v.SourceSnapshotID, g, current) != nil {
			return errPlanChanged
		}
	}
	if it.Action != "create" {
		latest, err := provider.GetRecord(ctx, it.Before[0].ID)
		if err != nil || !equalPlanRows(it.Before, []dns.Record{latest}) {
			return errPlanChanged
		}
	}
	if err := v.validateWrite(ctx, r, j, *it); err != nil {
		return err
	}
	intent := *it
	intent.State = "unknown"
	if err := savePlanItem(ctx, r.Store, j, intent, "running", "已记录写入意图", false); err != nil {
		return err
	}
	*it = intent
	if err := v.validateWrite(ctx, r, j, *it); err != nil {
		// No provider call has started. If the lease has moved, leave the durable
		// unknown marker for its new owner, who will observe rather than replay.
		failed := *it
		failed.State = "failed"
		if savePlanItem(ctx, r.Store, j, failed, "failed", "写入前已停止，未提交", false) == nil {
			*it = failed
		}
		return err
	}
	var err error
	switch it.Action {
	case "create":
		it.Receipt, err = provider.CreateRecord(ctx, it.Desired)
	case "update":
		it.Receipt, err = provider.UpdateRecord(ctx, it.Before[0].ID, it.Desired)
	case "delete":
		err = provider.DeleteRecord(ctx, it.Before[0].ID)
	default:
		return errSelection
	}
	if definitiveRejection(err) {
		failed := *it
		failed.State = "failed"
		if e := savePlanItem(ctx, r.Store, j, failed, "failed", "服务商拒绝写入，未提交", false); e != nil {
			return e
		}
		*it = failed
		return errors.New("服务商拒绝写入，请检查限流或记录版本后重试")
	}
	it.Ack = err == nil
	if err = savePlanItem(ctx, r.Store, j, *it, "unknown", "等待核对平台记录", false); err != nil {
		return err
	}
	rows, err := zoneplan.Read(ctx, d, provider)
	if err != nil {
		return errPlanPending
	}
	if err = observePlanItem(ctx, r.Store, j, v, it, rows, false); err != nil {
		return err
	}
	if it.State != "success" {
		return errPlanPending
	}
	if v.Mode == "cluster" {
		if !it.Owned || clusterConfirmChange(ctx, r.Store, d.ID, v.ClusterID, v.ClusterVersion, v.SourceSnapshotID, g, it.Observed) != nil {
			return errors.New("记录已写入，集群归属需人工核对")
		}
	}
	return nil
}
func (r *Runner) applyPlan(ctx context.Context, j store.Job) (any, error) {
	if err := r.check(ctx, j); err != nil {
		return nil, err
	}
	s := r.Store
	b, err := loadPlan(ctx, s, j.ResourceID)
	if err != nil {
		return nil, err
	}
	var q DNSPlanApply
	if json.Unmarshal(j.Payload, &q) != nil || q.Version != b.Version || b.Status != "claimed" || !q.Confirm || len(q.Keys) == 0 || len(q.Keys) != j.Total {
		return nil, errPlanChanged
	}
	v, err := b.view(ctx, s)
	if err != nil {
		return nil, err
	}
	items, err := readPlanItems(ctx, s, b.ID)
	if err != nil {
		return nil, err
	}
	if len(items) != len(q.Keys) {
		return nil, errPlanChanged
	}
	for _, key := range q.Keys {
		if _, ok := items[key]; !ok {
			return nil, errPlanChanged
		}
	}
	p, err := r.principal(ctx, j)
	if err != nil {
		return nil, err
	}
	d, provider, err := r.provider(ctx, p, b.TargetDomainID, "dns:write")
	if err != nil {
		return nil, errPlanChanged
	}
	// A lost lease, panic or crash can strand an intent between dispatch and
	// persistence of its receipt. Observe every such item before evaluating writes.
	for key, it := range items {
		if it.State == "unknown" {
			rows, e := zoneplan.Read(ctx, d, provider)
			if e != nil {
				return planResult(items, errPlanPending)
			}
			if e = observePlanItem(ctx, s, j, v, &it, rows, false); e != nil {
				return planResult(items, e)
			}
			items[key] = it
			if it.State == "unknown" {
				return planResult(items, errPlanPending)
			}
		}
	}
	for _, g := range v.diff {
		it, selected := items[g.Key]
		if !selected || it.State == "success" {
			continue
		}
		action, _ := v.action(g)
		if it.Action != action || action == "skip" || action != "create" && !q.ConfirmRisk {
			return planResult(items, errPlanChanged)
		}
		if err = v.validateWrite(ctx, r, j, it); err != nil {
			return planResult(items, err)
		}
		if err = planOverlap(ctx, s, b, map[string]bool{g.Key: true}); err != nil {
			return planResult(items, err)
		}
		if b.Mode == "compare" {
			sd, source, e := r.provider(ctx, p, b.SourceDomainID, "dns:read")
			if e != nil {
				return planResult(items, errPlanChanged)
			}
			live, e := zoneplan.Read(ctx, sd, source)
			if e != nil || !equalPlanRows(live, v.src.Records) {
				return planResult(items, errPlanChanged)
			}
		}
		live, e := zoneplan.Read(ctx, d, provider)
		if e != nil {
			return planResult(items, errPlanChanged)
		}
		expected, e := expectedTarget(v, items)
		if e != nil || !equalPlanRows(live, expected) {
			return planResult(items, errPlanChanged)
		}
		err = r.sendPlanItem(ctx, j, v, g, &it, d, provider, live)
		items[g.Key] = it
		if err != nil {
			return planResult(items, err)
		}
	}
	return planResult(items, nil)
}
