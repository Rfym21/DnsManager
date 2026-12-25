package httpapi

import (
	"context"
	"net/http"
	"strings"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

// Private request data survives the internal MCP-to-REST dispatch. A regular
// REST request cannot set this context or inject an unchecked weight map.
type mcpBatchKey struct{}
type mcpWeightKey struct{}
type mcpWeightMap struct {
	IDs     []string
	Weights map[string]int
}

func mcpBatchContext(r *http.Request, action string, args map[string]any) *http.Request {
	switch action {
	case "add", "update", "delete", "set_status", "set_remark", "weight_update", "weight_status":
		if value, ok := args["risk_confirmation"]; ok {
			delete(args, "risk_confirmation")
			confirmation, _ := value.(string)
			return r.WithContext(context.WithValue(r.Context(), mcpBatchKey{}, confirmation))
		}
	}
	return r
}

// JSON-RPC arrays may contain ordinary synchronous calls. Preserve their
// response shapes while counting each against the same cross-entry window.
func (a *API) guardMCPWrite(w http.ResponseWriter, r *http.Request, d store.Domain, op string, record dns.Record) bool {
	confirmation, batched := r.Context().Value(mcpBatchKey{}).(string)
	if !batched {
		return true
	}
	records := []dns.Record{record}
	target, ok := a.recordBatchTarget(w, r, d, op, records)
	if !ok {
		return false
	}
	return a.authorizeBatchRisk(w, r, []batchRiskTarget{target}, []any{op, records}, confirmation)
}

// Validate all IDs before enabling a weight group. Keep the group change and
// per-record writes under the same account lock and return partial receipts.
func (a *API) writeMCPWeights(w http.ResponseWriter, r *http.Request, d store.Domain, p dns.WeightProvider, group dns.Record, enabled bool) bool {
	ctx := r.Context()
	changes, hasMap := ctx.Value(mcpWeightKey{}).(mcpWeightMap)
	confirmation, batched := ctx.Value(mcpBatchKey{}).(string)
	if !hasMap && !batched {
		return false
	}
	records := []dns.Record{}
	if enabled {
		for _, id := range changes.IDs {
			records = append(records, dns.Record{ID: id})
		}
	}
	target, ok := a.recordBatchTarget(w, r, d, "weight", records)
	if !ok {
		return true
	}
	if target.Restricted {
		a.internal(w, r, store.ErrForbidden)
		return true
	}
	setGroup := !hasMap || !strings.EqualFold(group.Type, "CNAME") || !enabled
	if setGroup {
		key, err := zoneplan.GroupKey(group, d.ASCIIName, d.Provider)
		if err != nil {
			a.fail(w, r, 400, "invalid_batch", "权重分组无效")
			return true
		}
		found := false
		for i, row := range target.Snapshot {
			k, err := zoneplan.GroupKey(row, d.ASCIIName, d.Provider)
			if err == nil && k == key {
				found = true
				target.Changes = append(target.Changes, batchRiskChange{Operation: "weight", Before: &target.Snapshot[i]})
			}
		}
		if !found {
			a.fail(w, r, 409, "batch_changed", "权重分组不存在，请重新读取")
			return true
		}
	}
	if !a.authorizeBatchRisk(w, r, []batchRiskTarget{target}, []any{"weight", group, enabled, changes}, confirmation) {
		return true
	}
	if setGroup {
		if err := p.SetWeightGroup(ctx, group.Name, group.Type, group.Line, enabled); err != nil {
			a.providerError(w, r, err)
			return true
		}
	}
	if !enabled || !hasMap {
		send(w, 200, map[string]bool{"ok": true})
		return true
	}
	items := make([]any, 0, len(records))
	status := 200
	for _, id := range changes.IDs {
		access, err := a.Store.RecordAccess(ctx, principal(r), d.ID)
		if err != nil || !access.Can("dns:write") || access.Restricted {
			a.internal(w, r, store.ErrForbidden)
			return true
		}
		result := map[string]any{"ok": true}
		if err := p.SetWeight(ctx, id, changes.Weights[id]); err != nil {
			status = 422
			result = map[string]any{"code": "weight_failed", "message": safeProviderMessage(err)}
		}
		items = append(items, map[string]any{"record_id": id, "result": result})
	}
	send(w, status, map[string]any{"items": items})
	return true
}
