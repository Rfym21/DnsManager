package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	"github.com/go-chi/chi/v5/middleware"
)

const batchWindow = 15 * time.Minute

type batchRiskTarget struct {
	Domain     store.Domain
	Snapshot   []dns.Record
	Changes    []batchRiskChange
	Restricted bool
	Revision   string
	JobID      string
}
type batchRiskChange struct {
	Operation     string
	Before, After *dns.Record
}

// BatchRiskChallenge describes a reviewable rejection before enqueue or direct mutation.
type BatchRiskChallenge struct {
	Code      string          `json:"code"`
	Message   string          `json:"message"`
	RequestID string          `json:"request_id"`
	Risk      batchRiskReview `json:"batch_risk"`
}
type batchRiskReview struct {
	Confirmation string            `json:"confirmation"`
	ExpiresAt    time.Time         `json:"expires_at"`
	Domains      []batchRiskDomain `json:"domains"`
}
type batchRiskDomain struct {
	ID      string           `json:"domain_id"`
	Domain  string           `json:"domain"`
	Groups  []batchRiskGroup `json:"groups"`
	Reasons []string         `json:"reasons"`
}
type batchRiskGroup struct {
	Key       string `json:"key"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Line      string `json:"line"`
	Operation string `json:"operation"`
}

type batchRiskLimits struct {
	Percent, Items, Deletes int
}

func batchLimits() (batchRiskLimits, error) {
	limits := batchRiskLimits{Percent: 30, Items: 100, Deletes: 20}
	for key, v := range map[string]*int{"DNS_BATCH_PERCENT": &limits.Percent, "DNS_BATCH_ITEMS": &limits.Items, "DNS_BATCH_DELETES": &limits.Deletes} {
		if raw := os.Getenv(key); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 10000 || key == "DNS_BATCH_PERCENT" && n > 100 {
				return limits, errors.New("invalid batch risk threshold")
			}
			*v = n
		}
	}
	return limits, nil
}

type batchImpact struct {
	Updated, Deleted map[string]bool
	Items, Deletes   int
	Baseline         int
}

func newBatchImpact() batchImpact {
	return batchImpact{Updated: map[string]bool{}, Deleted: map[string]bool{}}
}
func (impact *batchImpact) merge(other batchImpact) {
	for k := range other.Updated {
		impact.Updated[k] = true
	}
	for k := range other.Deleted {
		impact.Deleted[k] = true
	}
	impact.Items += other.Items
	impact.Deletes += other.Deletes
	// Keep the smallest eligible denominator observed in the window so that
	// deleting a few groups cannot switch off the ten-group threshold.
	if other.Baseline >= 10 && (impact.Baseline == 0 || other.Baseline < impact.Baseline) {
		impact.Baseline = other.Baseline
	}
}
func criticalRecord(r dns.Record, zone string) string {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Name), "."))
	owner, _ := dns.CanonicalName(name)
	root := name == "@" || name == "" || strings.EqualFold(owner, zone)
	typ := strings.ToUpper(strings.TrimSpace(r.Type))
	switch typ {
	case "MX", "NS", "DS", "DNSKEY", "SOA":
		return "涉及关键 " + typ + " 记录"
	case "TXT":
		text := strings.ToLower(name + " " + r.Value + " " + strings.Join(r.Values, " "))
		if strings.HasPrefix(name, "_") || strings.Contains(text, "verif") || strings.Contains(text, "validat") || strings.Contains(text, "challenge") || strings.Contains(text, "domainkey") {
			return "涉及验证或安全策略 TXT 记录"
		}
	}
	if root {
		return "涉及根域记录"
	}
	return ""
}

// assessBatch counts each original group once per operation. Changing a record's
// type/owner also exposes its destination for review, without inflating the count.
func assessBatch(target batchRiskTarget, prior batchImpact, limits batchRiskLimits, total int) (batchImpact, batchRiskDomain, []string, error) {
	d := target.Domain
	impact := newBatchImpact()
	review := batchRiskDomain{ID: d.ID, Domain: d.Name, Reasons: []string{}}
	versions := make([]string, 0, len(target.Snapshot))
	groups := map[string]bool{}
	for _, row := range target.Snapshot {
		key, err := zoneplan.GroupKey(row, d.ASCIIName, d.Provider)
		if err != nil {
			return impact, review, nil, err
		}
		groups[key] = true
		versions = append(versions, dns.RecordVersion(row)+":"+row.Version)
	}
	slices.Sort(versions)
	impact.Baseline = len(groups)
	seen := map[string]bool{}
	reason := func(message string) {
		if message != "" && !slices.Contains(review.Reasons, message) {
			review.Reasons = append(review.Reasons, message)
		}
	}
	for _, change := range target.Changes {
		op := change.Operation
		if (op == "create" && change.After == nil) || (op != "create" && change.Before == nil) {
			return impact, review, nil, errors.New("incomplete risk change")
		}
		n := 1
		for _, record := range []*dns.Record{change.Before, change.After} {
			if record == nil {
				continue
			}
			n = max(n, len(record.Values))
			key, err := zoneplan.GroupKey(*record, d.ASCIIName, d.Provider)
			if err != nil {
				return impact, review, nil, err
			}
			if record == change.Before {
				if !groups[key] {
					return impact, review, nil, errors.New("record missing from snapshot")
				}
				if op == "delete" {
					impact.Deleted[key] = true
				} else {
					impact.Updated[key] = true
				}
			}
			if op == "zone_ttl" {
				reason("修改共享 TTL 将影响全域所有记录")
			}
			reason(criticalRecord(*record, d.ASCIIName))
			if !seen[op+key] {
				seen[op+key] = true
				review.Groups = append(review.Groups, batchRiskGroup{Key: key, Name: record.Name, Type: record.Type, Line: record.Line, Operation: op})
			}
		}
		impact.Items += n
		if op == "delete" {
			impact.Deletes += n
		}
	}
	prior.merge(impact)
	ratio := func(action string, count int) {
		if prior.Baseline >= 10 && count*100 > prior.Baseline*limits.Percent {
			if target.Restricted {
				reason(fmt.Sprintf("累计%s超过 %d%%", action, limits.Percent))
			} else {
				reason(fmt.Sprintf("累计%s %d 组，超过窗口内全域基准 %d 组的 %d%%", action, count, prior.Baseline, limits.Percent))
			}
		}
	}
	if len(impact.Updated) > 0 {
		ratio("更新", len(prior.Updated))
	}
	if len(impact.Deleted) > 0 {
		ratio("删除", len(prior.Deleted))
	}
	if impact.Deletes > 0 && prior.Deletes > limits.Deletes {
		reason(fmt.Sprintf("累计删除超过 %d 项", limits.Deletes))
	}
	if prior.Items > limits.Items {
		reason(fmt.Sprintf("域内累计变更超过 %d 项", limits.Items))
	} else if total > limits.Items {
		reason(fmt.Sprintf("本批次变更超过 %d 项", limits.Items))
	}
	return impact, review, versions, nil
}

func batchLegacy(r *http.Request) bool { return r.Context().Value(legacySourceKey{}) != nil }
func (a *API) rejectBatch(w http.ResponseWriter, r *http.Request, status int, code, message string) bool {
	if batchLegacy(r) {
		legacyReply(w, 200, -1, message)
	} else {
		a.fail(w, r, status, code, message)
	}
	return false
}
func (a *API) batchError(w http.ResponseWriter, r *http.Request, err error) bool {
	if batchLegacy(r) {
		legacyReply(w, 200, -1, "无法完成风险检查，请稍后重试")
	} else {
		a.internal(w, r, err)
	}
	return false
}
func (a *API) authorizeBatchRisk(w http.ResponseWriter, r *http.Request, targets []batchRiskTarget, binding any, confirmation string) bool {
	return a.reserveBatch(w, r, targets, binding, confirmation, nil)
}

// All entry points hold the relevant DNS account locks. Reserve the affected
// groups before any write, including synchronous legacy requests. The ordinary
// record queue commits in this same transaction.
func (a *API) reserveBatch(w http.ResponseWriter, r *http.Request, targets []batchRiskTarget, binding any, confirmation string, job *store.Job) bool {
	tx, err := a.Store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		return a.batchError(w, r, err)
	}
	defer tx.Rollback()
	if !a.reserveBatchTx(w, r, tx, targets, binding, confirmation, job) {
		return false
	}
	if err = tx.Commit(); err != nil {
		return a.batchError(w, r, err)
	}
	return true
}

// The caller commits the reservation only after the job and all intents are saved.
func (a *API) reserveBatchTx(w http.ResponseWriter, r *http.Request, tx *database.Tx, targets []batchRiskTarget, binding any, confirmation string, job *store.Job) bool {
	ctx := r.Context()
	limits, err := batchLimits()
	if len(targets) == 0 || err != nil {
		return a.rejectBatch(w, r, 422, "risk_unavailable", "批次为空或风险规则配置无效")
	}
	p := principal(r)
	total := 0
	seen := map[string]bool{}
	for _, target := range targets {
		id := target.Domain.ID
		if id == "" || seen[id] || len(target.Changes) == 0 {
			return a.rejectBatch(w, r, 422, "invalid_batch", "批次包含重复域名或空变更")
		}
		seen[id] = true
		for _, change := range target.Changes {
			count := 1
			if change.Before != nil {
				count = max(count, len(change.Before.Values))
			}
			if change.After != nil {
				count = max(count, len(change.After.Values))
			}
			total += count
		}
	}
	now := time.Now().UTC()
	// A queued job can outlive the window. Never stop counting an in-flight batch.
	if _, err = tx.ExecContext(ctx, `DELETE FROM dns_batch_reservations WHERE expires_at<=? AND NOT EXISTS (SELECT 1 FROM jobs WHERE jobs.id=dns_batch_reservations.job_id AND jobs.state IN ('queued','running','retry','unknown'))`, now); err != nil {
		return a.batchError(w, r, err)
	}
	review := batchRiskReview{ExpiresAt: now.Add(5 * time.Minute)}
	material := []any{"dns-risk-v1", p.User.ID, p.User.Role, p.SessionHash, store.Submission(p), r.URL.Path, r.Header.Get("Idempotency-Key"), binding, limits}
	high := false
	for _, target := range targets {
		prior := newBatchImpact()
		rows, err := tx.QueryContext(ctx, "SELECT id,impact_ciphertext FROM dns_batch_reservations WHERE domain_id=? ORDER BY id", target.Domain.ID)
		if err != nil {
			return a.batchError(w, r, err)
		}
		for rows.Next() {
			var id, enc string
			var previous batchImpact
			if err = rows.Scan(&id, &enc); err == nil {
				err = a.Store.Decrypt("batch-impact:"+id, enc, &previous)
			}
			if err != nil {
				rows.Close()
				return a.batchError(w, r, err)
			}
			material = append(material, id)
			prior.merge(previous)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return a.batchError(w, r, err)
		}
		impact, domain, versions, err := assessBatch(target, prior, limits, total)
		if err != nil {
			return a.rejectBatch(w, r, 422, "risk_unavailable", "无法核实完整记录组，请重新读取域名快照")
		}
		d := target.Domain
		material = append(material, d.ID, d.AccountID, d.Provider, d.ProviderDomainID, d.ASCIIName, target.Revision, versions, impact)
		review.Domains = append(review.Domains, domain)
		high = high || len(domain.Reasons) > 0
		id, err := store.ID()
		if err != nil {
			return a.batchError(w, r, err)
		}
		enc, err := a.Store.Encrypt("batch-impact:"+id, impact)
		if err != nil {
			return a.batchError(w, r, err)
		}
		var jobID any
		if job != nil {
			jobID = job.ID
		} else if target.JobID != "" {
			jobID = target.JobID
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO dns_batch_reservations(id,domain_id,job_id,expires_at,impact_ciphertext) VALUES(?,?,?,?,?)", id, d.ID, jobID, now.Add(batchWindow), enc); err != nil {
			return a.batchError(w, r, err)
		}
	}
	if high || confirmation != "" {
		data, err := json.Marshal(material)
		if err != nil {
			return a.batchError(w, r, err)
		}
		scope := "batch-confirmation:" + cryptobox.Hash(string(data))
		var expires time.Time
		if len(confirmation) > 512 || a.Store.Decrypt(scope, confirmation, &expires) != nil || !time.Now().Before(expires) {
			if !high {
				return a.rejectBatch(w, r, 409, "batch_changed", "确认范围已变化，请重新提交原始请求")
			}
			review.Confirmation, err = a.Store.Encrypt(scope, review.ExpiresAt)
			if err != nil {
				return a.batchError(w, r, err)
			}
			message := "高风险批次尚未执行，请核对分组和原因后重新确认"
			w.Header().Set("Cache-Control", "no-store")
			if batchLegacy(r) {
				send(w, 200, map[string]any{"code": -1, "msg": message, "batch_risk": review})
			} else {
				send(w, 422, BatchRiskChallenge{Code: "batch_risk_confirmation_required", Message: message, RequestID: middleware.GetReqID(ctx), Risk: review})
			}
			return false
		}
	}
	if job != nil {
		if err = a.Store.InsertJobTx(ctx, tx, *job); err != nil {
			if store.IsDuplicate(err) {
				err = store.ErrConflict
			}
			return a.batchError(w, r, err)
		}
	}
	if high {
		if err = a.Store.AuditTx(ctx, tx, p.User.ID, "dns.batch.confirm", "request", r.URL.Path, "", middleware.GetReqID(ctx), map[string]int{"domains": len(targets), "items": total}); err != nil {
			return a.batchError(w, r, err)
		}
	}
	return true
}
