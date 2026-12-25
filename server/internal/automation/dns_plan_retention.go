package automation

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cluster"
)

const settledPlanItems = `NOT EXISTS (
	SELECT 1 FROM dns_plan_items i WHERE i.plan_id=p.id AND (
		i.updated_at>=? OR i.state NOT IN ('success','pending') OR
		(i.state='pending' AND (p.status<>'claimed' OR NOT EXISTS (
			SELECT 1 FROM jobs j WHERE j.id=p.apply_job_id AND j.resource_id=p.id
			AND j.kind='dns_plan_apply' AND j.state='cancelled')))))
	AND NOT EXISTS (SELECT 1 FROM job_items ji JOIN dns_plan_items i ON i.group_key=ji.resource_id
		WHERE ji.job_id=p.apply_job_id AND i.plan_id=p.id AND i.state='pending')`

func retentionIDs(rows *sql.Rows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (r *Runner) pruneDNSPlans(ctx context.Context, cutoff time.Time) error {
	const batch = 100
	last := ""
	for removed := 0; removed < batch; {
		ids, err := retentionIDs(r.Store.DB.QueryContext(ctx, `SELECT p.id FROM dns_plans p
			WHERE p.id>? AND p.created_at<? AND p.expires_at<? AND p.status IN ('collecting','ready','claimed')
			AND `+settledPlanItems+` ORDER BY p.id LIMIT ?`, last, cutoff, cutoff, cutoff, batch))
		if err != nil {
			return err
		}
		for _, id := range ids {
			deleted, err := r.deleteDNSPlan(ctx, id, cutoff)
			if err != nil {
				return err
			}
			if deleted {
				removed++
				if removed == batch {
					return nil
				}
			}
		}
		if len(ids) < batch {
			break
		}
		last = ids[len(ids)-1]
	}
	return nil
}

const expiredPlanSnapshots = `SELECT z.id FROM zone_snapshots z
	LEFT JOIN zone_history_policies h ON h.domain_id=z.domain_id AND h.account_id=z.account_id
	WHERE z.source='plan' AND z.status IN ('complete','incomplete')
	AND z.created_at<DATE_SUB(UTC_TIMESTAMP(6),INTERVAL COALESCE(h.retention_days,?) DAY)
	AND (h.baseline_id IS NULL OR h.baseline_id<>z.id)
	AND NOT EXISTS (SELECT 1 FROM zone_snapshot_refs ref WHERE ref.snapshot_id=z.id)
	AND NOT EXISTS (SELECT 1 FROM zone_history_alerts alert WHERE alert.domain_id=z.domain_id
		AND alert.status='open' AND (alert.snapshot_id=z.id OR alert.baseline_id=z.id))
	AND (z.status='incomplete' OR z.record_count=0 OR EXISTS (
		SELECT 1 FROM zone_snapshots newer WHERE newer.domain_id=z.domain_id AND newer.account_id=z.account_id
		AND newer.source<>'cluster' AND newer.status='complete' AND newer.record_count>0 AND newer.generation>z.generation))`

func (r *Runner) prunePlanSnapshots(ctx context.Context) error {
	ids, err := retentionIDs(r.Store.DB.QueryContext(ctx, expiredPlanSnapshots+" ORDER BY z.created_at,z.id LIMIT 100", defaultHistoryRetentionDays))
	if err != nil {
		return err
	}
	return r.deletePlanSnapshots(ctx, ids)
}

func snapshotIDFilter(ids []string) (string, []any) {
	args := make([]any, len(ids))
	for index, id := range ids {
		args[index] = id
	}
	return " IN (?" + strings.Repeat(",?", len(ids)-1) + ")", args
}

func (r *Runner) deletePlanSnapshots(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := r.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	filter, args := snapshotIDFilter(ids)
	if _, err = retentionIDs(tx.QueryContext(ctx, "SELECT id FROM zone_snapshots WHERE id"+filter+" ORDER BY id FOR UPDATE", args...)); err != nil {
		return err
	}
	eligible, err := retentionIDs(tx.QueryContext(ctx, expiredPlanSnapshots+" AND z.id"+filter, append([]any{defaultHistoryRetentionDays}, args...)...))
	if err != nil || len(eligible) == 0 {
		return err
	}
	filter, args = snapshotIDFilter(eligible)
	if _, err = tx.ExecContext(ctx, "DELETE FROM zone_snapshots WHERE id"+filter, args...); err != nil {
		return err
	}
	return tx.Commit()
}

// Cluster candidates are synthetic. History retention deliberately excludes
// them, so release obsolete or orphaned candidates under the job policy.
func (r *Runner) pruneClusterSnapshots(ctx context.Context, cutoff time.Time) error {
	_, err := r.Store.DB.ExecContext(ctx, `DELETE FROM zone_snapshots WHERE source='cluster' AND created_at<? AND status<>'collecting'
		AND NOT EXISTS (SELECT 1 FROM zone_snapshot_refs r WHERE r.snapshot_id=zone_snapshots.id)
		AND NOT EXISTS (SELECT 1 FROM cluster_sync_policies p WHERE p.snapshot_id=zone_snapshots.id) LIMIT 100`, cutoff)
	return err
}

func (r *Runner) deleteDNSPlan(ctx context.Context, id string, cutoff time.Time) (bool, error) {
	plan, err := loadPlan(ctx, r.Store, id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	tx, err := r.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// queuePlan locks the parent before pinning its target snapshot. Check
	// the pins only after this lock so no child can lose its before-image.
	var locked string
	err = tx.QueryRowContext(ctx, `SELECT id FROM dns_plans WHERE id=? AND status=? AND version=?
		AND created_at<? AND expires_at<? FOR UPDATE`, id, plan.Status, plan.Version, cutoff, cutoff).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if plan.ClusterID != "" {
		held, err := cluster.HoldsPlan(ctx, r.Store, tx, plan.ClusterID, id)
		if err != nil || held {
			return false, err
		}
	}
	if plan.Status == "claimed" {
		var complete bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM jobs j WHERE j.id=? AND j.resource_id=? AND j.kind='dns_plan_apply'
			AND j.total>0 AND j.total=(SELECT COUNT(*) FROM dns_plan_items WHERE plan_id=?))`, plan.ApplyJobID, id, id).Scan(&complete)
		if err != nil || !complete {
			return false, err
		}
	}
	var eligible bool
	err = tx.QueryRowContext(ctx, `SELECT NOT EXISTS (
		SELECT 1 FROM jobs j WHERE j.id IN (?,?) AND (j.updated_at>=? OR j.state NOT IN ('succeeded','failed','cancelled')
		OR (j.kind='dns_plan_apply' AND j.state='failed')
		OR EXISTS (SELECT 1 FROM job_items ji WHERE ji.job_id=j.id AND ji.state IN ('running','unknown'))))
		AND `+settledPlanItems+`
		AND NOT EXISTS (SELECT 1 FROM zone_snapshot_refs WHERE snapshot_id=? AND ref_type='dns-plan' AND ref_id<>?)
		AND NOT EXISTS (SELECT 1 FROM business_events WHERE dispatched_at IS NULL AND (event_key LIKE ? OR event_key LIKE ? OR event_key LIKE ?))
		AND NOT EXISTS (SELECT 1 FROM notification_outbox WHERE state<>'sent' AND (event_key LIKE ? OR event_key LIKE ?))
		FROM dns_plans p WHERE p.id=?`,
		plan.JobID, plan.ApplyJobID, cutoff, cutoff, plan.TargetSnapshotID, id,
		"%"+id+"%", "job:"+plan.JobID+":%", "job:"+plan.ApplyJobID+":%",
		"job:"+plan.JobID+":%", "job:"+plan.ApplyJobID+":%", id).Scan(&eligible)
	if err != nil || !eligible {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM zone_snapshot_refs WHERE ref_type='dns-plan' AND ref_id=?", id); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM dns_plans WHERE id=?", id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
