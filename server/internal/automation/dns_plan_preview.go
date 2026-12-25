package automation

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

// QueueDNSPlan starts a read-only comparison. Historical input must be a complete,
// non-synthetic snapshot of the target. Internal modes have separate entry points.
func QueueDNSPlan(ctx context.Context, s *store.Store, p store.Principal, q DNSPlanRequest) (DNSPlanAccepted, error) {
	if q.Mode == "" {
		q.Mode = "compare"
	}
	switch q.Mode {
	case "compare":
		if q.SourceDomainID == "" || q.SourceDomainID == q.TargetDomainID || q.SourceSnapshotID != "" {
			return DNSPlanAccepted{}, errInvalidPlan
		}
	case "restore":
		if q.SourceDomainID != "" || q.SourceSnapshotID == "" {
			return DNSPlanAccepted{}, errInvalidPlan
		}
		q.SourceDomainID = q.TargetDomainID
	default:
		return DNSPlanAccepted{}, errInvalidPlan
	}
	return queuePlan(ctx, s, p, q, "", "", "")
}

// QueueClusterPlan binds a synthetic snapshot to an administrator-owned policy revision.
func QueueClusterPlan(ctx context.Context, s *store.Store, p store.Principal, domainID, snapshotID, policyID, policyVersion string) (string, string, error) {
	if policyID == "" || policyVersion == "" || snapshotID == "" {
		return "", "", errInvalidPlan
	}
	a, err := queuePlan(ctx, s, p, DNSPlanRequest{Mode: "cluster", SourceDomainID: domainID, TargetDomainID: domainID, SourceSnapshotID: snapshotID}, "", policyID, policyVersion)
	return a.PlanID, a.JobID, err
}

// ReverseDNSPlan schedules a fresh comparison against the original target before-image.
func ReverseDNSPlan(ctx context.Context, s *store.Store, p store.Principal, id string) (DNSPlanAccepted, error) {
	b, err := loadPlan(ctx, s, id)
	if err != nil {
		return DNSPlanAccepted{}, err
	}
	if err = b.access(ctx, s, p, true); err != nil {
		return DNSPlanAccepted{}, err
	}
	if b.Mode == "cluster" || b.Mode == "reverse" || b.Status != "claimed" {
		return DNSPlanAccepted{}, errInvalidPlan
	}
	j, err := s.Job(ctx, b.ApplyJobID)
	if err != nil || !planTerminal(j.State) {
		return DNSPlanAccepted{}, errPlanChanged
	}
	items, err := readPlanItems(ctx, s, id)
	if err != nil {
		return DNSPlanAccepted{}, err
	}
	for _, item := range items {
		if item.Owned && item.State == "success" {
			return queuePlan(ctx, s, p, DNSPlanRequest{Mode: "reverse", SourceDomainID: b.TargetDomainID, TargetDomainID: b.TargetDomainID, SourceSnapshotID: b.TargetSnapshotID}, id, "", "")
		}
	}
	return DNSPlanAccepted{}, errPlanPending
}

func planTerminal(state string) bool {
	return slices.Contains([]string{"succeeded", "failed", "cancelled", "partial", "unknown"}, state)
}

func queuePlan(ctx context.Context, s *store.Store, p store.Principal, q DNSPlanRequest, parent, cluster, revision string) (DNSPlanAccepted, error) {
	var a DNSPlanAccepted
	if err := planAccess(ctx, s, p, q.SourceDomainID, q.TargetDomainID, q.Mode, false); err != nil {
		return a, err
	}
	src, err := bindPlan(ctx, s, q.SourceDomainID)
	if err != nil {
		return a, err
	}
	dst, err := bindPlan(ctx, s, q.TargetDomainID)
	if err != nil {
		return a, err
	}
	if src.Zone != dst.Zone || src.Remote == "" || dst.Remote == "" || q.Mode == "compare" && (src.Account == dst.Account || src.Provider == dst.Provider && src.Remote == dst.Remote) {
		return a, errInvalidPlan
	}
	if q.SourceSnapshotID != "" {
		var source string
		if err = s.DB.QueryRowContext(ctx, "SELECT source FROM zone_snapshots WHERE id=? AND domain_id=? AND account_id=? AND status='complete'", q.SourceSnapshotID, dst.ID, dst.Account).Scan(&source); err != nil || (source == "cluster") != (q.Mode == "cluster") {
			return a, errInvalidPlan
		}
	}
	if a.PlanID, err = store.ID(); err != nil {
		return a, err
	}
	if a.JobID, err = store.ID(); err != nil {
		return a, err
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	expires := now.Add(15 * time.Minute)
	b := planData{DNSPlan: DNSPlan{ID: a.PlanID, Mode: q.Mode, SourceDomainID: src.ID, TargetDomainID: dst.ID, SourceSnapshotID: q.SourceSnapshotID, SourceProvider: src.Provider, TargetProvider: dst.Provider, Zone: src.Zone, JobID: a.JobID, ParentID: parent, PolicyVersion: planPolicy, CreatedAt: now.Format(time.RFC3339Nano), ExpiresAt: expires.Format(time.RFC3339Nano), Summary: map[string]int{"same": 0, "add": 0, "conflict": 0, "unsupported": 0, "target_only": 0}}, Source: src, Target: dst, ClusterID: cluster, ClusterVersion: revision}
	enc, err := s.Encrypt("dns-plan:"+a.PlanID, b)
	if err != nil {
		return a, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return a, err
	}
	defer tx.Rollback()
	if parent != "" {
		var locked string
		err = tx.QueryRowContext(ctx, "SELECT id FROM dns_plans WHERE id=? AND status='claimed' FOR UPDATE", parent).Scan(&locked)
		if errors.Is(err, sql.ErrNoRows) {
			return a, errPlanChanged
		}
		if err != nil {
			return a, err
		}
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO dns_plans(id,owner_id,target_domain_id,job_id,status,data_ciphertext,created_at,expires_at) VALUES(?,?,?,?,'collecting',?,?,?)", a.PlanID, p.User.ID, dst.ID, a.JobID, enc, now, expires)
	if err != nil {
		return a, err
	}
	if q.SourceSnapshotID != "" {
		if err = pinPlanSnapshot(ctx, tx, a.PlanID, q.SourceSnapshotID); err != nil {
			return a, err
		}
	}
	if err = s.InsertJobTx(ctx, tx, store.Job{ID: a.JobID, OwnerID: p.User.ID, Kind: previewKind, ResourceID: a.PlanID, DomainID: dst.ID, Payload: []byte("{}"), Submission: store.Submission(p), MaxAttempts: 1, Total: 2}); err != nil {
		return a, err
	}
	return a, tx.Commit()
}
func pinPlanSnapshot(ctx context.Context, tx *database.Tx, id, snapshotID string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO zone_snapshot_refs(snapshot_id,ref_type,ref_id) VALUES(?,'dns-plan',?)", snapshotID, id)
	return err
}
func lockPlanJob(ctx context.Context, tx *database.Tx, j store.Job, allowCancelled bool) error {
	var cancelled bool
	err := tx.QueryRowContext(ctx, "SELECT cancel_requested FROM jobs WHERE id=? AND state='running' AND lease_owner=? AND fencing_token=? AND lease_until>UTC_TIMESTAMP(6) FOR UPDATE", j.ID, j.LeaseOwner, j.FencingToken).Scan(&cancelled)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrLeaseLost
	}
	if err != nil {
		return err
	}
	if cancelled && !allowCancelled {
		return store.ErrCancelled
	}
	return nil
}
func (r *Runner) previewPlan(ctx context.Context, j store.Job) (any, error) {
	s := r.Store
	if err := r.check(ctx, j); err != nil {
		return nil, err
	}
	b, err := loadPlan(ctx, s, j.ResourceID)
	if err != nil {
		return nil, err
	}
	if b.Status == "ready" {
		return b.Summary, nil
	}
	if b.Status != "collecting" || !time.Now().Before(b.Expires) {
		return nil, errPlanExpired
	}
	p, err := r.principal(ctx, j)
	if err != nil {
		return nil, err
	}
	pair := make([]zoneplan.Snapshot, 2)
	for i, id := range []string{b.SourceDomainID, b.TargetDomainID} {
		if err = r.check(ctx, j); err != nil {
			return nil, err
		}
		if i == 0 && b.SourceSnapshotID != "" {
			pair[i], err = zoneplan.Load(ctx, s, id, b.SourceSnapshotID)
		} else {
			d, provider, e := r.provider(ctx, p, id, "dns:read")
			if e != nil {
				return nil, errPlanChanged
			}
			pair[i], err = zoneplan.Capture(ctx, s, d, provider, "plan")
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errors.New("DNS 采集不完整，请检查服务商限流、容量与当前区域后重新采集")
		}
		if err = s.SaveJobItem(ctx, j, store.JobItem{Index: i, ResourceID: id, State: "succeeded", Detail: []byte(`{"message":"快照采集完成"}`)}); err != nil {
			return nil, err
		}
	}
	src, dst := pair[0], pair[1]
	diff, err := zoneplan.Compare(src, dst)
	if err != nil {
		return nil, errInvalidPlan
	}
	if b.Mode == "reverse" {
		parent, err := readPlanItems(ctx, s, b.ParentID)
		if err != nil {
			return nil, err
		}
		b.Reverse = map[string]string{}
		for _, g := range diff {
			old, ok := parent[g.Key]
			if !ok {
				continue
			}
			if !old.Owned || old.State != "success" || !equalPlanRows(old.Observed, g.Target) {
				b.Reverse[g.Key] = "conflict"
				continue
			}
			if old.Action == "create" && g.Kind == "target_only" {
				b.Reverse[g.Key] = "delete"
			}
			if old.Action == "update" && g.Kind == "conflict" && equalPlanRows(g.Source, old.Before) {
				b.Reverse[g.Key] = "update"
			}
		}
	}
	b.markReverseConflicts(diff)
	for _, g := range diff {
		b.Summary[g.Kind]++
		if len(g.Target) > 0 {
			b.TargetGroups++
		}
	}
	b.SourceSnapshotID = src.ID
	b.TargetSnapshotID = dst.ID
	b.SourceTime = src.CreatedAt.UTC().Format(time.RFC3339Nano)
	b.TargetTime = dst.CreatedAt.UTC().Format(time.RFC3339Nano)
	b.Version = b.digest(diff)
	if b.Version == "" {
		return nil, errInvalidPlan
	}
	enc, err := s.Encrypt("dns-plan:"+b.ID, b.planData)
	if err != nil {
		return nil, err
	}
	if err = r.check(ctx, j); err != nil {
		return nil, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = lockPlanJob(ctx, tx, j, false); err != nil {
		return nil, err
	}
	if b.Mode == "compare" {
		if err = pinPlanSnapshot(ctx, tx, b.ID, src.ID); err != nil {
			return nil, err
		}
	}
	if err = pinPlanSnapshot(ctx, tx, b.ID, dst.ID); err != nil {
		return nil, err
	}
	result, err := tx.ExecContext(ctx, "UPDATE dns_plans SET data_ciphertext=?,status='ready',version=? WHERE id=? AND status='collecting' AND expires_at>UTC_TIMESTAMP(6)", enc, b.Version, b.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return nil, errPlanExpired
	}
	return b.Summary, tx.Commit()
}
func (b savedPlan) digest(diff []zoneplan.DiffGroup) string {
	return planHash([]any{b.ID, b.SourceSnapshotID, b.TargetSnapshotID, b.PolicyVersion, b.ParentID, b.ClusterID, b.ClusterVersion, b.Reverse, diff})
}

type planView struct {
	savedPlan
	src, dst zoneplan.Snapshot
	diff     []zoneplan.DiffGroup
}

func (b savedPlan) view(ctx context.Context, s *store.Store) (planView, error) {
	v := planView{savedPlan: b}
	var err error
	if v.src, err = zoneplan.Load(ctx, s, b.SourceDomainID, b.SourceSnapshotID); err != nil {
		return v, errPlanChanged
	}
	if v.dst, err = zoneplan.Load(ctx, s, b.TargetDomainID, b.TargetSnapshotID); err != nil {
		return v, errPlanChanged
	}
	v.diff, err = zoneplan.Compare(v.src, v.dst)
	b.markReverseConflicts(v.diff)
	if err != nil || b.Version == "" || b.digest(v.diff) != b.Version {
		return v, errPlanChanged
	}
	return v, nil
}
func (b savedPlan) markReverseConflicts(groups []zoneplan.DiffGroup) {
	for i, g := range groups {
		if b.Mode == "reverse" && b.Reverse[g.Key] == "conflict" {
			groups[i].Kind = "conflict"
			groups[i].Reasons = append(groups[i].Reasons, "当前记录未匹配本次操作的完整写后回执")
		}
	}
}
func (v planView) action(g zoneplan.DiffGroup) (string, string) {
	if v.Mode == "reverse" && v.Reverse[g.Key] != "delete" && v.Reverse[g.Key] != "update" {
		return "skip", "缺少本次操作的完整回执，或记录后来已被修改"
	}
	if g.Kind == "same" || g.Kind == "unsupported" || g.Kind == "target_only" && v.Mode != "reverse" {
		return "skip", ""
	}
	supported := func(provider string) bool { return provider == "cloudflare" || provider == "dnspod" }
	if !supported(v.SourceProvider) || !supported(v.TargetProvider) || v.Mode == "compare" && v.SourceProvider == v.TargetProvider {
		return "skip", "该平台组合仅开放对照"
	}
	if g.Name == v.Zone || g.Line != "default" || g.Route != "" || !slices.Contains([]string{"A", "AAAA", "TXT", "CNAME"}, g.Type) {
		return "skip", "根域、特殊线路与关键类型仅供查看"
	}
	if len(g.Source) > 1 || len(g.Target) > 1 {
		return "skip", "多值记录组需要人工核实"
	}
	for _, rows := range [][]dns.Record{g.Source, g.Target} {
		for _, record := range rows {
			if !record.Enabled || record.Proxied || record.Line == "1" || record.Weight != nil || len(record.Values) > 1 || record.Priority != nil && *record.Priority != 0 {
				return "skip", "代理、停用、权重或特殊优先级禁止写入"
			}
			if g.Type == "TXT" && protectedPlanTXT(g.Name, record) {
				return "skip", "验证及安全策略 TXT 仅供查看"
			}
		}
	}
	if len(g.Target) > 0 && (g.Target[0].ID == "" || g.Target[0].Version == "") {
		return "skip", "目标缺少可验证的记录标识或版本"
	}
	if v.Mode == "reverse" && v.Reverse[g.Key] == "delete" {
		return "delete", ""
	}
	if len(g.Source) != 1 {
		return "skip", ""
	}
	if _, err := zoneplan.ForTarget(g.Source[0], v.src, v.dst); err != nil {
		return "skip", "无法无损转换为目标格式"
	}
	if g.Kind == "add" {
		return "create", ""
	}
	if g.Kind == "conflict" && len(g.Target) == 1 {
		return "update", "必须显式确认更新，保留原记录标识"
	}
	return "skip", ""
}
func protectedPlanTXT(name string, r dns.Record) bool {
	text := strings.ToLower(r.Value + strings.Join(r.Values, ""))
	if strings.Contains(name, "_") {
		return true
	}
	for _, marker := range []string{"verify", "verification", "validation", "challenge", "token", "v=spf", "v=dkim", "v=dmarc", "v=bimi", "ownership", "domainkey", "site-auth"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}
