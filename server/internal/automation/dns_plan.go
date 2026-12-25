package automation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

const (
	previewKind = "dns_plan_preview"
	applyKind   = "dns_plan_apply"
	planPolicy  = "dns-1"
)

// DNSPlanRequest names registered zones or an existing, complete history snapshot.
type DNSPlanRequest struct {
	SourceDomainID   string `json:"source_domain_id,omitempty"`
	TargetDomainID   string `json:"target_domain_id"`
	Mode             string `json:"mode,omitempty"`
	SourceSnapshotID string `json:"source_snapshot_id,omitempty"`
}

// DNSPlanApply freezes the exact groups selected on the displayed revision.
type DNSPlanApply struct {
	Version          string   `json:"version"`
	Keys             []string `json:"keys"`
	Confirm          bool     `json:"confirm"`
	ConfirmRisk      bool     `json:"confirm_risk,omitempty"`
	RiskConfirmation string   `json:"risk_confirmation,omitempty"`
	IdempotencyKey   string   `json:"idempotency_key"`
}

// DNSPlanAccepted links an asynchronous request to the plan and task center.
type DNSPlanAccepted struct {
	PlanID string `json:"plan_id"`
	JobID  string `json:"job_id"`
}

// DNSPlan describes an immutable comparison and its latest task, without credentials.
type DNSPlan struct {
	ID               string         `json:"id"`
	Mode             string         `json:"mode"`
	Status           string         `json:"status"`
	SourceDomainID   string         `json:"source_domain_id"`
	TargetDomainID   string         `json:"target_domain_id"`
	SourceSnapshotID string         `json:"source_snapshot_id"`
	TargetSnapshotID string         `json:"target_snapshot_id"`
	SourceProvider   string         `json:"source_provider"`
	TargetProvider   string         `json:"target_provider"`
	Zone             string         `json:"zone"`
	JobID            string         `json:"job_id"`
	ApplyJobID       string         `json:"apply_job_id"`
	CreatedAt        string         `json:"created_at"`
	ExpiresAt        string         `json:"expires_at"`
	SourceTime       string         `json:"source_time"`
	TargetTime       string         `json:"target_time"`
	Version          string         `json:"version"`
	ParentID         string         `json:"parent_id"`
	PolicyVersion    string         `json:"policy_version"`
	BlockedReason    string         `json:"blocked_reason"`
	JobState         string         `json:"job_state"`
	ErrorMessage     string         `json:"error_message"`
	CanApply         bool           `json:"can_apply"`
	CanReverse       bool           `json:"can_reverse"`
	CanUpdate        bool           `json:"can_update"`
	CanRetry         bool           `json:"can_retry"`
	CanReconcile     bool           `json:"can_reconcile"`
	Summary          map[string]int `json:"summary"`
	TargetGroups     int            `json:"target_groups"`
}

// DNSPlanGroup exposes authorized DNS rows, stripped of metadata and TXT contents.
type DNSPlanGroup struct {
	Key     string       `json:"key"`
	Name    string       `json:"name"`
	Type    string       `json:"type"`
	Line    string       `json:"line"`
	Route   string       `json:"route"`
	Kind    string       `json:"kind"`
	Reasons []string     `json:"reasons"`
	Source  []dns.Record `json:"source"`
	Target  []dns.Record `json:"target"`
	Action  string       `json:"action"`
	Result  string       `json:"result"`
}

// DNSPlanPage contains a filtered page of one authorized comparison.
type DNSPlanPage struct {
	Plan       DNSPlan        `json:"plan"`
	Items      []DNSPlanGroup `json:"items"`
	Pagination map[string]int `json:"pagination"`
}

// DNSPlanList contains the plans currently visible to this caller.
type DNSPlanList struct {
	Items      []DNSPlan      `json:"items"`
	Pagination map[string]int `json:"pagination"`
}

// DNSPlanError exposes only stable, non-sensitive validation errors to clients.
type DNSPlanError struct {
	Status        int
	Code, Message string
}

func (e *DNSPlanError) Error() string { return e.Message }

var (
	errInvalidPlan  = &DNSPlanError{422, "invalid_plan", "请使用已登记的同名区域和完整快照"}
	errPlanChanged  = &DNSPlanError{409, "plan_changed", "区域绑定、快照或计划版本已变化，请重新采集"}
	errPlanExpired  = &DNSPlanError{409, "plan_expired", "计划已过期，请重新采集"}
	errPlanClaimed  = &DNSPlanError{409, "plan_claimed", "该计划已占用，或幂等键已绑定其他选择"}
	errPlanDisabled = &DNSPlanError{403, "plan_disabled", "该方向或操作未启用写入"}
	errPlanPending  = &DNSPlanError{409, "plan_unresolved", "目标记录仍有未核对的写入，请先核对"}
	errSelection    = &DNSPlanError{422, "invalid_selection", "请选择不超过 10000 个可执行的记录组，不能重复或混选受保护项"}
	errPlanConfirm  = &DNSPlanError{422, "confirmation_required", "必须确认所选记录组，更新或反向删除需额外确认"}
)

type planBinding struct{ ID, Account, Remote, Zone, Provider, ConfigHash string }
type planData struct {
	DNSPlan
	Source, Target            planBinding
	ClusterID, ClusterVersion string
	// Decisions are frozen for a reversal, even when the parent is reconciled later.
	Reverse map[string]string
}
type savedPlan struct {
	planData
	Owner   string
	Expires time.Time
}

type clusterCheck func(context.Context, *store.Store, string, string, string, string, zoneplan.DiffGroup, []dns.Record) error

var clusterCheckChange, clusterConfirmChange clusterCheck

func registerClusterChecks(check, confirm clusterCheck) {
	clusterCheckChange, clusterConfirmChange = check, confirm
}

func init() {
	registerJobHandler(previewKind, (*Runner).previewPlan)
	registerJobHandler(applyKind, (*Runner).applyPlan)
	for _, kind := range []string{previewKind, applyKind} {
		registerJobCheck(kind, (*Runner).checkPlan)
		registerJobLocks(kind, func(w *Worker, ctx context.Context, j store.Job) ([]string, error) {
			b, err := loadPlan(ctx, w.Store, j.ResourceID)
			if err != nil {
				return nil, err
			}
			return b.locks(), nil
		})
	}
}

func (b savedPlan) locks() []string {
	keys := []string{"object:" + b.ID, "dns-account:" + b.Source.Account, "dns-account:" + b.Target.Account}
	if b.ClusterID != "" {
		keys = append(keys, "object:"+b.ClusterID)
	}
	return keys
}
func planHash(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func bindPlan(ctx context.Context, s *store.Store, id string) (planBinding, error) {
	d, err := s.Domain(ctx, id)
	if err != nil {
		return planBinding{}, err
	}
	a, err := s.Account(ctx, d.AccountID)
	if err != nil {
		return planBinding{}, err
	}
	return planBinding{d.ID, d.AccountID, d.ProviderDomainID, d.ASCIIName, d.Provider, planHash(a.Config)}, nil
}
func (b savedPlan) verify(ctx context.Context, s *store.Store) error {
	if b.PolicyVersion != planPolicy {
		return errPlanChanged
	}
	for _, old := range []planBinding{b.Source, b.Target} {
		live, err := bindPlan(ctx, s, old.ID)
		if err != nil || live != old {
			return errPlanChanged
		}
	}
	return nil
}
func (b savedPlan) enabled(action string) bool {
	key := "DNS_PLAN_CREATE_ALLOW"
	if action == "delete" || action == "update" {
		key = "DNS_PLAN_CHANGE_ALLOW"
	} else if action != "create" {
		return false
	}
	direction := b.Source.Account + "/" + b.Source.ID + ">" + b.Target.Account + "/" + b.Target.ID
	return slices.Contains(strings.Split(os.Getenv(key), ","), direction)
}
func planAccess(ctx context.Context, s *store.Store, p store.Principal, source, target, mode string, write bool) error {
	if p.DomainID != "" || source == "" || target == "" || !p.User.Enabled || p.User.ID == "" || mode == "cluster" && (!p.Admin() || p.Token) {
		return store.ErrForbidden
	}
	var active store.Principal
	if p.Token {
		var scopes []byte
		if p.TokenHash == "" || s.DB.QueryRowContext(ctx, "SELECT scopes FROM api_tokens WHERE token_hash=? AND user_id=? AND expires_at>UTC_TIMESTAMP(6)", p.TokenHash, p.User.ID).Scan(&scopes) != nil || json.Unmarshal(scopes, &active.Scopes) != nil {
			return store.ErrForbidden
		}
		active.Token = true
	}
	check := func(id, scope string) bool {
		ok, e := s.CanDomain(ctx, p, id, scope)
		return e == nil && ok && p.AllowsScope(scope) && active.AllowsScope(scope)
	}
	if !check(source, "dns:read") || !check(target, "dns:read") || (write || mode == "restore" || mode == "reverse") && !check(target, "dns:write") {
		return store.ErrForbidden
	}
	return nil
}
func (b savedPlan) access(ctx context.Context, s *store.Store, p store.Principal, write bool) error {
	if b.Owner != p.User.ID && (!p.Admin() || !p.AllowsScope("admin")) {
		return store.ErrForbidden
	}
	return planAccess(ctx, s, p, b.SourceDomainID, b.TargetDomainID, b.Mode, write)
}
func loadPlan(ctx context.Context, s *store.Store, id string) (savedPlan, error) {
	var b savedPlan
	var cipher, status, version string
	var apply sql.NullString
	err := s.DB.QueryRowContext(ctx, "SELECT owner_id,data_ciphertext,status,version,apply_job_id,expires_at FROM dns_plans WHERE id=?", id).Scan(&b.Owner, &cipher, &status, &version, &apply, &b.Expires)
	if err != nil {
		return b, err
	}
	if err = s.Decrypt("dns-plan:"+id, cipher, &b.planData); err != nil {
		return b, err
	}
	b.Status = status
	b.Version = version
	b.ApplyJobID = apply.String
	if b.ID != id || b.Target.ID != b.TargetDomainID || b.Source.ID != b.SourceDomainID {
		return b, errPlanChanged
	}
	return b, nil
}

// CanDNSPlanJob authorizes task, log and SSE access against both live grants.
func CanDNSPlanJob(ctx context.Context, s *store.Store, p store.Principal, j store.Job) bool {
	b, err := loadPlan(ctx, s, j.ResourceID)
	return err == nil && b.matches(j) && b.access(ctx, s, p, j.Kind == applyKind) == nil
}
func (b savedPlan) matches(j store.Job) bool {
	return j.DomainID == b.TargetDomainID && j.ResourceID == b.ID && j.Submission != nil && j.Submission.DomainID == "" && (j.Kind == previewKind && b.JobID == j.ID && b.Owner == j.OwnerID || j.Kind == applyKind && b.ApplyJobID == j.ID)
}
func (r *Runner) checkPlan(ctx context.Context, j store.Job, p store.Principal) error {
	b, err := loadPlan(ctx, r.Store, j.ResourceID)
	if err != nil {
		return err
	}
	if !b.matches(j) || b.access(ctx, r.Store, p, j.Kind == applyKind) != nil {
		return store.ErrForbidden
	}
	return b.verify(ctx, r.Store)
}
