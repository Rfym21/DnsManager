package automation

import (
	"context"
	"database/sql"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

// Bounded deletes preserve active/unknown jobs and unpublished event evidence.
func (r *Runner) cleanup(ctx context.Context) error {
	var policy struct {
		AuditDays int `json:"audit_days"`
		JobDays   int `json:"job_days"`
	}
	if err := r.Store.Setting(ctx, "retention", &policy); err != nil && err != sql.ErrNoRows {
		return err
	}
	if policy.AuditDays < 7 {
		policy.AuditDays = 180
	}
	if policy.JobDays < 7 {
		policy.JobDays = 90
	}
	release, err := r.Store.LockResources(ctx, []string{"retention"})
	if err != nil {
		return nil
	}
	defer release()
	audit := time.Now().UTC().AddDate(0, 0, -policy.AuditDays)
	jobs := time.Now().UTC().AddDate(0, 0, -policy.JobDays)
	if err = r.pruneDNSPlans(ctx, jobs); err != nil {
		return err
	}
	if err = r.prunePlanSnapshots(ctx); err != nil {
		return err
	}
	if err = r.pruneClusterSnapshots(ctx, jobs); err != nil {
		return err
	}
	if err = zoneplan.Prune(ctx, r.Store); err != nil {
		return err
	}
	for _, item := range []struct {
		query string
		args  []any
	}{
		{"DELETE FROM sessions WHERE expires_at<UTC_TIMESTAMP(6) LIMIT 500", nil},
		{"DELETE FROM login_attempts WHERE expires_at<UTC_TIMESTAMP(6) LIMIT 500", nil},
		{"DELETE FROM login_tickets WHERE expires_at<UTC_TIMESTAMP(6) LIMIT 500", nil},
		{"DELETE FROM settings WHERE name LIKE 'captcha_used:%' AND updated_at<DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 DAY) LIMIT 500", nil},
		{"DELETE FROM worker_heartbeats WHERE last_seen<DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 DAY) LIMIT 500", nil},
		{"DELETE FROM audit_events WHERE created_at<? LIMIT 500", []any{audit}},
		{`DELETE FROM jobs WHERE updated_at<?
			AND (state IN ('succeeded','failed','cancelled') OR (state='partial' AND kind NOT IN ('deployments','dns_plan_apply','dns_plan_preview')))
			AND NOT EXISTS(SELECT 1 FROM dns_plans p WHERE p.id=jobs.resource_id AND jobs.kind IN ('dns_plan_apply','dns_plan_preview'))
			AND NOT EXISTS(SELECT 1 FROM job_items ji WHERE ji.job_id=jobs.id AND ji.state IN ('running','unknown'))
			AND NOT EXISTS(SELECT 1 FROM certificate_workflow_runs w WHERE w.active_certificate IS NOT NULL AND jobs.occurrence_key LIKE CONCAT('workflow:',w.id,':%'))
			AND NOT EXISTS(SELECT 1 FROM business_events b WHERE b.event_key LIKE CONCAT('%',jobs.id,'%') AND b.dispatched_at IS NULL) LIMIT 100`, []any{jobs}},
		{"DELETE FROM notification_outbox WHERE state='sent' AND updated_at<? LIMIT 500", []any{jobs}},
		{"DELETE FROM business_events WHERE dispatched_at IS NOT NULL AND created_at<? LIMIT 500", []any{jobs}},
	} {
		if _, err = r.Store.DB.ExecContext(ctx, item.query, item.args...); err != nil {
			return err
		}
	}
	return nil
}
