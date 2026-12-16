package httpapi

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"net/http"
)

func (a *API) optimizationQuotas(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var configured automation.OptimizationData
	err := a.Store.Setting(r.Context(), "optimization", &configured)
	if err != nil && err != sql.ErrNoRows {
		a.internal(w, r, err)
		return
	}
	sources := []automation.OptimizationData{}
	if configured.SourceProvider != "" {
		sources = append(sources, configured)
	} else {
		objects, e := a.Store.Objects(r.Context(), "optimizations")
		if e != nil {
			a.internal(w, r, e)
			return
		}
		seen := map[[32]byte]bool{}
		for _, o := range objects {
			var d automation.OptimizationData
			if json.Unmarshal(o.Data, &d) != nil {
				continue
			}
			if d.SourceProvider == "" || d.SourceProvider == "custom" {
				continue
			}
			key, _ := json.Marshal([]any{d.SourceProvider, d.SourceConfig})
			hash := sha256.Sum256(key)
			if !seen[hash] {
				seen[hash] = true
				sources = append(sources, d)
			}
		}
	}
	if len(sources) == 0 {
		a.fail(w, r, 409, "source_unconfigured", "请先在系统设置配置默认优选来源，或在优选任务配置来源")
		return
	}
	if len(sources) > 20 {
		a.fail(w, r, 413, "too_many_sources", "请配置默认来源后查询余额")
		return
	}
	items := []map[string]any{}
	failed := 0
	for _, d := range sources {
		result, e := automation.QueryOptimizationQuota(r.Context(), a.Store, d)
		item := map[string]any{"source_provider": d.SourceProvider, "result": result}
		if e != nil {
			item["error"] = e.Error()
			failed++
		}
		items = append(items, item)
	}
	send(w, 200, map[string]any{"items": items, "failed": failed})
}
