package httpapi

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

type queuedRecordBatch struct {
	DomainIDs []string          `json:"domain_ids"`
	Records   []dns.Record      `json:"records"`
	Operation string            `json:"operation"`
	Revisions map[string]string `json:"record_grant_revisions,omitempty"`
	Bindings  map[string]string `json:"record_target_bindings"`
	Digest    string            `json:"request_digest,omitempty"`
}

// A retry after an accepted delete must still find the original job even if
// that record no longer exists. Never use the idempotency key to change scope.
func (a *API) existingBatch(w http.ResponseWriter, r *http.Request, key, digest string) bool {
	var id string
	err := a.Store.DB.QueryRowContext(r.Context(), "SELECT id FROM jobs WHERE idempotency_key=?", key).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		a.internal(w, r, err)
		return true
	}
	previous, err := a.Store.Job(r.Context(), id)
	if err != nil {
		a.internal(w, r, err)
		return true
	}
	var data queuedRecordBatch
	if previous.Kind != "record_batch" || previous.OwnerID != principal(r).User.ID || json.Unmarshal(previous.Payload, &data) != nil || data.Digest != digest {
		a.internal(w, r, store.ErrConflict)
		return true
	}
	previous.Result = redactJSON(previous.Result)
	send(w, 202, map[string]any{"job": previous})
	return true
}

func (a *API) submitRecordBatch(w http.ResponseWriter, r *http.Request, payload queuedRecordBatch, confirmation string) {
	ctx := r.Context()
	p := principal(r)
	if p.DomainID != "" && len(payload.DomainIDs) != 1 {
		a.fail(w, r, 403, "forbidden", "域名会话不能操作跨域名批次")
		return
	}
	if payload.Operation != "create" && len(payload.DomainIDs) != 1 {
		a.fail(w, r, 400, "invalid_batch", "更新或删除时只能选择一个域名")
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if len(key) > 128 {
		a.fail(w, r, 400, "invalid_key", "幂等键过长")
		return
	}
	domains := make([]store.Domain, 0, len(payload.DomainIDs))
	locks := []string{}
	payload.Revisions = map[string]string{}
	payload.Bindings = map[string]string{}
	seen := map[string]bool{}
	for _, id := range payload.DomainIDs {
		if seen[id] {
			a.fail(w, r, 400, "invalid_batch", "域名不可重复")
			return
		}
		seen[id] = true
		access, err := a.Store.RecordAccess(ctx, p, id)
		if err != nil || !access.Can("dns:write") {
			a.internal(w, r, store.ErrForbidden)
			return
		}
		if access.Restricted {
			payload.Revisions[id] = access.Revision
		}
		d, err := a.Store.Domain(ctx, id)
		if err != nil {
			a.internal(w, r, err)
			return
		}
		domains = append(domains, d)
		payload.Bindings[id] = store.BatchTargetBinding(d)
		locks = append(locks, "dns-account:"+d.AccountID)
	}
	if key != "" {
		key = p.User.ID + ":" + key
		raw, err := json.Marshal([]any{payload, store.Submission(p)})
		if err != nil {
			a.internal(w, r, err)
			return
		}
		payload.Digest = cryptobox.Hash(string(raw))
		if a.existingBatch(w, r, key, payload.Digest) {
			return
		}
	}
	release, err := a.Store.LockResources(ctx, locks)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	defer release()
	targets := make([]batchRiskTarget, 0, len(domains))
	for _, domain := range domains {
		target, ok := a.recordBatchTarget(w, r, domain, payload.Operation, payload.Records)
		if !ok {
			return
		}
		targets = append(targets, target)
	}
	for _, domain := range domains {
		current, err := a.Store.RecordAccess(ctx, p, domain.ID)
		if err != nil || !current.Can("dns:write") || current.Revision != payload.Revisions[domain.ID] {
			a.internal(w, r, store.ErrForbidden)
			return
		}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	jobID, err := store.ID()
	if err != nil {
		a.internal(w, r, err)
		return
	}
	j := store.Job{ID: jobID, Kind: "record_batch", OwnerID: p.User.ID, Payload: b, Total: len(domains) * len(payload.Records), IdempotencyKey: key, Submission: store.Submission(p)}
	if len(domains) == 1 {
		j.DomainID = domains[0].ID
	}
	if !a.reserveBatch(w, r, targets, payload, confirmation, &j) {
		return
	}
	j, err = a.Store.Job(ctx, j.ID)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 202, map[string]any{"job": j})
}

// Read the unfiltered zone for the denominator only. The response includes
// exclusively selected, authorized groups and never returns their raw values.
func (a *API) recordBatchTarget(w http.ResponseWriter, r *http.Request, d store.Domain, op string, records []dns.Record) (batchRiskTarget, bool) {
	target := batchRiskTarget{Domain: d}
	ctx := r.Context()
	access, err := a.Store.RecordAccess(ctx, principal(r), d.ID)
	if err != nil || !access.Can("dns:write") {
		return target, a.rejectBatch(w, r, 403, "forbidden", "没有操作权限")
	}
	target.Restricted = access.Restricted
	target.Revision = access.Revision
	action := op
	switch op {
	case "enable", "disable":
		action = "status"
	case "remark", "group", "weight":
		action = "update"
	}
	descriptor, _ := dns.Lookup(d.Provider)
	seen := map[string]bool{}
	for _, record := range records {
		if op != "create" && (record.ID == "" || seen[record.ID]) {
			return target, a.rejectBatch(w, r, 400, "invalid_batch", "记录 ID 不能为空或重复")
		}
		seen[record.ID] = true
		if op == "create" || op == "update" {
			if access.Restricted && descriptor.Capabilities.ZoneTTL && record.TTL > 1 {
				return target, a.rejectBatch(w, r, 403, "forbidden", "受限权限不能修改整域 TTL")
			}
			if !access.Allows(record.Name, record.Type, action) {
				return target, a.rejectBatch(w, r, 403, "forbidden", "没有操作权限")
			}
			if err := dns.ValidateProviderRecord(record, d.ASCIIName, descriptor.Capabilities); err != nil {
				return target, a.rejectBatch(w, r, 400, "invalid_batch", err.Error())
			}
		}
	}
	byID := map[string]*dns.Record{}
	if op != "create" || descriptor.Capabilities.ZoneTTL {
		account, err := a.Store.Account(ctx, d.AccountID)
		if err != nil {
			return target, a.batchError(w, r, err)
		}
		provider, err := a.DNSFactory(account.Provider, account.Config, d.ProviderDomainID, d.ASCIIName)
		if err == nil {
			target.Snapshot, err = zoneplan.Read(ctx, d, provider)
		}
		if err != nil {
			message := "无法获取完整快照，未执行变更"
			if batchLegacy(r) {
				message = map[string]string{"enable": "成功启用0条解析记录，", "disable": "成功暂停0条解析记录，", "delete": "成功删除0条解析记录，"}[op] + message
			}
			return target, a.rejectBatch(w, r, 422, "risk_unavailable", message)
		}
		for i, record := range target.Snapshot {
			byID[record.ID] = &target.Snapshot[i]
		}
	}
	zoneTTL := false
	for i := range records {
		record := &records[i]
		change := batchRiskChange{Operation: op}
		if op != "create" {
			row := byID[record.ID]
			if row == nil || !access.Allows(row.Name, row.Type, action) {
				if access.Restricted {
					return target, a.rejectBatch(w, r, 403, "forbidden", "没有操作权限")
				}
				return target, a.rejectBatch(w, r, 409, "batch_changed", "记录不存在或已更改，请重新选择")
			}
			if op == "update" && record.Enabled != row.Enabled && (!access.Allows(row.Name, row.Type, "status") || !access.Allows(record.Name, record.Type, "status")) {
				return target, a.rejectBatch(w, r, 403, "forbidden", "没有记录状态操作权限")
			}
			visible := *row
			if access.Restricted {
				visible.Metadata = nil
			}
			version := dns.RecordVersion(visible)
			if record.Version != "" && record.Version != version {
				return target, a.rejectBatch(w, r, 409, "batch_changed", "记录已修改，请重新选择")
			}
			record.Version = version
			change.Before = row
		}
		if op == "create" || op == "update" {
			change.After = record
			zoneTTL = zoneTTL || descriptor.Capabilities.ZoneTTL && record.TTL > 1
		}
		target.Changes = append(target.Changes, change)
	}
	if zoneTTL {
		for i := range target.Snapshot {
			target.Changes = append(target.Changes, batchRiskChange{Operation: "zone_ttl", Before: &target.Snapshot[i]})
		}
	}
	current, err := a.Store.RecordAccess(ctx, principal(r), d.ID)
	if err != nil || !current.Can("dns:write") || current.Revision != access.Revision {
		return target, a.rejectBatch(w, r, 403, "forbidden", "权限已变更")
	}
	return target, true
}
func (a *API) guardDirectBatch(w http.ResponseWriter, r *http.Request, d store.Domain, ids []string, op, value, confirmation string) bool {
	if len(ids) < 1 || len(ids) > 10000 {
		return a.rejectBatch(w, r, 400, "invalid_batch", "请选择 1–10000 条记录")
	}
	rows := make([]dns.Record, len(ids))
	for i, id := range ids {
		rows[i].ID = id
	}
	target, ok := a.recordBatchTarget(w, r, d, op, rows)
	if !ok {
		return false
	}
	return a.authorizeBatchRisk(w, r, []batchRiskTarget{target}, []any{op, value, rows}, confirmation)
}
