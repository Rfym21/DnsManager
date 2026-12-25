package automation

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cluster"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

const clusterScanKind = "cluster_scan"

func init() {
	registerJobHandler(clusterScanKind, (*Runner).scanCluster)
	registerJobCheck(clusterScanKind, (*Runner).checkClusterScan)
	registerSchedule((*Runner).scheduleClusters)
	registerClusterChecks(checkClusterChange, confirmClusterChange)
}

type clusterScan struct {
	Revision int64 `json:"revision"`
}

func (r *Runner) checkClusterScan(ctx context.Context, j store.Job, user store.Principal) error {
	var input clusterScan
	if j.Submission == nil || !user.Admin() || user.Token || json.Unmarshal(j.Payload, &input) != nil {
		return store.ErrForbidden
	}
	p, err := cluster.Get(ctx, r.Store, j.ResourceID)
	if err != nil {
		return err
	}
	if !p.Active() || p.Version != input.Revision || p.DomainID != j.DomainID || p.JobID != j.ID {
		return store.ErrConflict
	}
	_, err = p.Bound(ctx, r.Store)
	return err
}

func (r *Runner) scheduleClusters(ctx context.Context) error {
	due, err := cluster.List(ctx, r.Store, true)
	if err != nil {
		return err
	}
	var failed []error
	for _, p := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, err = queueClusterScan(ctx, r.Store, store.Principal{}, p.ID, p.Version, true)
		if err != nil && !errors.Is(err, store.ErrResourceBusy) && !errors.Is(err, store.ErrConflict) {
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}

// QueueClusterScan enqueues a full, read-only scan against the selected policy revision.
func QueueClusterScan(ctx context.Context, s *store.Store, user store.Principal, id string, revision int64) (string, error) {
	if !user.Admin() || user.Token {
		return "", store.ErrForbidden
	}
	return queueClusterScan(ctx, s, user, id, revision, false)
}

func queueClusterScan(ctx context.Context, s *store.Store, user store.Principal, id string, revision int64, scheduled bool) (string, error) {
	unlock, err := s.LockResources(ctx, []string{"object:" + id, "job-submit:" + id})
	if err != nil {
		return "", err
	}
	defer unlock()
	p, err := cluster.Get(ctx, s, id)
	if err != nil {
		return "", err
	}
	if p.Version != revision || !p.Active() {
		return "", store.ErrConflict
	}
	if scheduled {
		due, e := time.Parse(time.RFC3339Nano, p.NextRunAt)
		if e != nil || !p.Scheduled() || due.After(time.Now()) {
			return "", store.ErrConflict
		}
	}
	if _, err = p.Bound(ctx, s); err != nil {
		if scheduled && (errors.Is(err, store.ErrForbidden) || errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrConflict)) {
			_, err = s.DB.ExecContext(ctx, `UPDATE cluster_sync_policies SET mode='paused',revision=revision+1,scan_id='',snapshot_id='',plan_id='',next_run_at=NULL,last_error='原管理员权限或域名绑定失效，已暂停' WHERE id=? AND revision=?`, p.ID, p.Version)
		}
		return "", err
	}
	if scheduled {
		user.User, err = s.User(ctx, p.OwnerID)
		if err != nil {
			return "", err
		}
	}
	if !user.Admin() || user.Token || !user.User.Enabled {
		return "", store.ErrForbidden
	}
	if err = s.CheckJobSubmission(ctx, id); err != nil {
		return "", err
	}
	jobID, err := store.ID()
	if err != nil {
		return "", err
	}
	data, _ := json.Marshal(clusterScan{revision})
	job := store.Job{ID: jobID, Kind: clusterScanKind, ResourceID: p.ID, OwnerID: user.User.ID, DomainID: p.DomainID, Submission: store.Submission(user), Payload: data, MaxAttempts: 1}
	var next any
	if p.Scheduled() {
		next = time.Now().UTC().Add(cluster.Interval)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = s.InsertJobTx(ctx, tx, job); err != nil {
		return "", err
	}
	res, err := tx.ExecContext(ctx, `UPDATE cluster_sync_policies SET job_id=?,next_run_at=?,last_error='',scan_id='',snapshot_id='',plan_id='' WHERE id=? AND revision=?`, job.ID, next, p.ID, revision)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", store.ErrConflict
	}
	return job.ID, tx.Commit()
}

func (r *Runner) scanCluster(ctx context.Context, j store.Job) (any, error) {
	if err := r.check(ctx, j); err != nil {
		return nil, err
	}
	p, err := cluster.Get(ctx, r.Store, j.ResourceID)
	if err != nil {
		return nil, err
	}
	fail := func(reason string) (any, error) {
		if e := r.check(ctx, j); e != nil {
			return nil, e
		}
		if e := cluster.Publish(ctx, r.Store, p, j, nil, reason); e != nil {
			return nil, e
		}
		return nil, errors.New(reason)
	}
	desired, err := cluster.Read(ctx, p)
	if err != nil {
		return fail("集群读取未完成，请检查网络、命名空间、只读令牌和 CA 证书")
	}
	if err = r.check(ctx, j); err != nil {
		return nil, err
	}
	user, err := r.principal(ctx, j)
	if err != nil {
		return nil, err
	}
	d, provider, err := r.provider(ctx, user, p.DomainID, "dns:read")
	if err != nil {
		return fail("无法访问该域名的 DNS 账户")
	}
	current, err := zoneplan.Read(ctx, d, provider)
	if err != nil {
		return fail("DNS 区域读取不完整，无法生成差异")
	}
	entries, err := cluster.Compare(ctx, r.Store, p, d.Provider, desired, current)
	if err != nil {
		return fail("无法核对所有权和记录差异，请检查策略范围")
	}
	if err = r.check(ctx, j); err != nil {
		return nil, err
	}
	if err = cluster.Publish(ctx, r.Store, p, j, entries, ""); err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, row := range entries {
		counts[row.Kind]++
	}
	return counts, nil
}

// PrepareClusterPlan binds a single approved scan to one reviewable DNS plan.
// No cloud mutations are performed here or in the full-list scheduler.
func PrepareClusterPlan(ctx context.Context, s *store.Store, user store.Principal, id string, revision int64, scanID string) (DNSPlanAccepted, error) {
	var accepted DNSPlanAccepted
	if !user.Admin() || user.Token {
		return accepted, store.ErrForbidden
	}
	unlock, err := s.LockResources(ctx, []string{"object:" + id})
	if err != nil {
		return accepted, err
	}
	defer unlock()
	p, err := cluster.Get(ctx, s, id)
	if err != nil {
		return accepted, err
	}
	if p.Mode != "enabled" || p.Version != revision || p.ScanID != scanID || p.PlanID != "" || !p.Fresh() {
		return accepted, store.ErrConflict
	}
	d, err := p.Bound(ctx, s)
	if err != nil {
		return accepted, err
	}
	entries, err := cluster.Report(ctx, s, p)
	if err != nil {
		return accepted, err
	}
	records := cluster.Candidates(entries)
	if len(records) == 0 {
		return accepted, store.ErrConflict
	}
	snap, err := zoneplan.Save(ctx, s, d, records, "cluster")
	if err != nil {
		return accepted, err
	}
	accepted.PlanID, accepted.JobID, err = QueueClusterPlan(ctx, s, user, p.DomainID, snap.ID, p.ID, p.ScanID)
	if err != nil {
		return accepted, err
	}
	// Both preview and apply hold the policy lock. If binding fails after the
	// queue commit the orphaned plan can never pass checkClusterChange.
	res, err := s.DB.ExecContext(ctx, `UPDATE cluster_sync_policies SET plan_id=?,snapshot_id=? WHERE id=? AND revision=? AND mode='enabled' AND scan_id=? AND plan_id=''`, accepted.PlanID, snap.ID, p.ID, p.Version, scanID)
	if err != nil {
		return accepted, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return accepted, store.ErrConflict
	}
	return accepted, nil
}

func clusterApproval(ctx context.Context, s *store.Store, domainID, id, scanID, snapshotID string, g zoneplan.DiffGroup) (cluster.Policy, cluster.Entry, error) {
	p, err := cluster.Get(ctx, s, id)
	if err != nil || p.Mode != "enabled" || p.DomainID != domainID || p.ScanID != scanID || p.SnapshotID != snapshotID || snapshotID == "" || p.PlanID == "" {
		return p, cluster.Entry{}, store.ErrConflict
	}
	rows, err := cluster.Report(ctx, s, p)
	if err != nil {
		return p, cluster.Entry{}, err
	}
	entry, err := cluster.Match(rows, g)
	return p, entry, err
}

func checkClusterChange(ctx context.Context, s *store.Store, domainID, id, scanID, snapshotID string, g zoneplan.DiffGroup, current []dns.Record) error {
	p, approved, err := clusterApproval(ctx, s, domainID, id, scanID, snapshotID, g)
	if err != nil {
		return err
	}
	if !p.Fresh() {
		return store.ErrConflict
	}
	d, err := p.Bound(ctx, s)
	if err != nil {
		return err
	}
	desired, err := cluster.Read(ctx, p)
	if err != nil {
		return err
	}
	live, err := cluster.Compare(ctx, s, p, d.Provider, desired, current)
	if err != nil {
		return err
	}
	e, err := cluster.Match(live, g)
	if err != nil || !approved.SameSource(e) || !p.Fresh() {
		return store.ErrConflict
	}
	_, err = p.Bound(ctx, s)
	return err
}

func confirmClusterChange(ctx context.Context, s *store.Store, domainID, id, scanID, snapshotID string, g zoneplan.DiffGroup, confirmed []dns.Record) error {
	p, approved, err := clusterApproval(ctx, s, domainID, id, scanID, snapshotID, g)
	if err != nil {
		return err
	}
	d, err := s.Domain(ctx, p.DomainID)
	if err != nil {
		return err
	}
	return cluster.Confirm(ctx, s, p, d.Provider, approved, confirmed)
}
