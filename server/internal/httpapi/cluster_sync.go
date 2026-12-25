package httpapi

import (
	"errors"
	"net/http"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/cluster"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/go-chi/chi/v5"
)

func init() {
	registerFeatureRoutes(func(a *API, r chi.Router) {
		r.Get("/cluster-sync-policies", a.listClusterPolicies)
		r.Get("/cluster-sync-policies/{id}", a.getClusterPolicy)
		r.Post("/cluster-sync-policies", a.createClusterPolicy)
		r.Post("/cluster-sync-policies/{id}/mode", a.setClusterMode)
		r.Post("/cluster-sync-policies/{id}/credentials", a.rotateClusterCredentials)
		r.Post("/cluster-sync-policies/{id}/scan", a.scanClusterPolicy)
		r.Post("/cluster-sync-policies/{id}/plan", a.planClusterPolicy)
	})
}
func (a *API) clusterAdmin(w http.ResponseWriter, r *http.Request) bool {
	user := principal(r)
	if !user.Admin() || user.Token || user.SessionHash == "" {
		a.fail(w, r, 403, "forbidden", "集群策略仅允许管理员完整会话访问")
		return false
	}
	return true
}
func (a *API) clusterError(w http.ResponseWriter, r *http.Request, err error) {
	var planErr *automation.DNSPlanError
	switch {
	case errors.Is(err, cluster.ErrInvalid):
		a.fail(w, r, 422, "invalid_policy", cluster.ErrInvalid.Error())
	case errors.Is(err, store.ErrConflict):
		a.fail(w, r, 409, "cluster_changed", "请检查策略模式和版本，并在成功扫描后 15 分钟内操作。每次扫描只能生成一份计划。")
	case errors.As(err, &planErr):
		a.fail(w, r, planErr.Status, planErr.Code, planErr.Message)
	default:
		a.internal(w, r, err)
	}
}
func (a *API) listClusterPolicies(w http.ResponseWriter, r *http.Request) {
	if !a.clusterAdmin(w, r) {
		return
	}
	items, err := cluster.List(r.Context(), a.Store, false)
	if err != nil {
		a.clusterError(w, r, err)
		return
	}
	send(w, 200, map[string]any{"items": items})
}
func (a *API) getClusterPolicy(w http.ResponseWriter, r *http.Request) {
	if !a.clusterAdmin(w, r) {
		return
	}
	p, err := cluster.Get(r.Context(), a.Store, chi.URLParam(r, "id"))
	if err != nil {
		a.clusterError(w, r, err)
		return
	}
	entries, err := cluster.Report(r.Context(), a.Store, p)
	if err != nil {
		a.clusterError(w, r, err)
		return
	}
	rows := make([]cluster.Diff, len(entries))
	for i, e := range entries {
		rows[i] = e.Diff
	}
	send(w, 200, map[string]any{"policy": p, "items": rows})
}
func (a *API) createClusterPolicy(w http.ResponseWriter, r *http.Request) {
	if !a.clusterAdmin(w, r) {
		return
	}
	var input struct {
		DomainID  string `json:"domain_id"`
		Name      string `json:"name"`
		Endpoint  string `json:"endpoint"`
		Namespace string `json:"namespace"`
		Suffix    string `json:"suffix"`
		cluster.Credentials
	}
	if !a.decode(w, r, &input) {
		return
	}
	p, err := cluster.Create(r.Context(), a.Store, cluster.Policy{DomainID: input.DomainID, Name: input.Name, Endpoint: input.Endpoint, Namespace: input.Namespace, Suffix: input.Suffix, Credentials: input.Credentials, OwnerID: principal(r).User.ID})
	if err != nil {
		a.clusterError(w, r, err)
		return
	}
	send(w, 201, map[string]any{"policy": p})
}
func (a *API) configureCluster(w http.ResponseWriter, r *http.Request, version int64, mode string, credentials *cluster.Credentials) {
	ctx := r.Context()
	id := chi.URLParam(r, "id")
	unlock, err := a.Store.LockResources(ctx, []string{"object:" + id})
	if err != nil {
		a.clusterError(w, r, err)
		return
	}
	defer unlock()
	p, err := cluster.Get(ctx, a.Store, id)
	if err != nil {
		a.clusterError(w, r, err)
		return
	}
	if version != p.Version {
		a.clusterError(w, r, store.ErrConflict)
		return
	}
	p, err = cluster.Configure(ctx, a.Store, p, mode, credentials)
	if err != nil {
		a.clusterError(w, r, err)
		return
	}
	if err = a.Store.Audit(ctx, principal(r).User.ID, "cluster."+p.Mode, "cluster_sync_policies", p.ID, p.DomainID, "", map[string]any{"version": p.Version, "rotation": credentials != nil}); err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]any{"policy": p})
}
func (a *API) setClusterMode(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Version int64  `json:"version"`
		Mode    string `json:"mode"`
	}
	if !a.clusterAdmin(w, r) || !a.decode(w, r, &input) {
		return
	}
	a.configureCluster(w, r, input.Version, input.Mode, nil)
}
func (a *API) rotateClusterCredentials(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Version int64 `json:"version"`
		cluster.Credentials
	}
	if !a.clusterAdmin(w, r) || !a.decode(w, r, &input) {
		return
	}
	a.configureCluster(w, r, input.Version, "preview", &input.Credentials)
}
func (a *API) scanClusterPolicy(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Version int64 `json:"version"`
	}
	if !a.clusterAdmin(w, r) || !a.decode(w, r, &input) {
		return
	}
	id, err := automation.QueueClusterScan(r.Context(), a.Store, principal(r), chi.URLParam(r, "id"), input.Version)
	if err != nil {
		a.clusterError(w, r, err)
		return
	}
	send(w, 202, map[string]string{"job_id": id})
}
func (a *API) planClusterPolicy(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Version int64  `json:"version"`
		ScanID  string `json:"scan_id"`
	}
	if !a.clusterAdmin(w, r) || !a.decode(w, r, &input) {
		return
	}
	accepted, err := automation.PrepareClusterPlan(r.Context(), a.Store, principal(r), chi.URLParam(r, "id"), input.Version, input.ScanID)
	if err != nil {
		a.clusterError(w, r, err)
		return
	}
	send(w, 202, accepted)
}
