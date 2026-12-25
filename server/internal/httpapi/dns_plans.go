package httpapi

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/go-chi/chi/v5"
)

func init() {
	registerFeatureRoutes(func(a *API, r chi.Router) {
		r.Post("/dns-plans", a.createDNSPlan)
		r.Get("/dns-plans", a.listDNSPlans)
		r.Get("/dns-plans/{id}", a.getDNSPlan)
		r.Post("/dns-plans/{id}/apply", a.applyDNSPlan)
		r.Post("/dns-plans/{id}/reverse", a.reverseDNSPlan)
	})
}

// Reject restricted sessions and missing token scopes before looking up a plan.
// The automation layer also checks ownership and both live domain grants.
func (a *API) allowDNSPlan(w http.ResponseWriter, r *http.Request, write bool) bool {
	p := principal(r)
	if p.DomainID != "" || !p.AllowsScope("dns:read") || write && !p.AllowsScope("dns:write") {
		a.internal(w, r, store.ErrForbidden)
		return false
	}
	return true
}

func (a *API) createDNSPlan(w http.ResponseWriter, r *http.Request) {
	var q automation.DNSPlanRequest
	if !a.allowDNSPlan(w, r, false) || !a.decode(w, r, &q) {
		return
	}
	accepted, err := automation.QueueDNSPlan(r.Context(), a.Store, principal(r), q)
	if err != nil {
		a.planRecoveryError(w, r, err)
		return
	}
	send(w, http.StatusAccepted, accepted)
}

func dnsPlanPagination(r *http.Request, size int) (int, int, bool) {
	page := 1
	values := r.URL.Query()
	if values.Has("page") {
		page, _ = strconv.Atoi(values.Get("page"))
	}
	if values.Has("page_size") {
		size, _ = strconv.Atoi(values.Get("page_size"))
	}
	return page, size, page > 0 && page <= 1000000 && size > 0 && size <= 100
}

func (a *API) listDNSPlans(w http.ResponseWriter, r *http.Request) {
	if !a.allowDNSPlan(w, r, false) {
		return
	}
	page, size, ok := dnsPlanPagination(r, 20)
	if !ok {
		a.fail(w, r, 422, "invalid_plan", "请检查计划列表分页参数")
		return
	}
	result, err := automation.ListDNSPlans(r.Context(), a.Store, principal(r), page, size)
	if err != nil {
		a.planRecoveryError(w, r, err)
		return
	}
	send(w, http.StatusOK, result)
}

func (a *API) getDNSPlan(w http.ResponseWriter, r *http.Request) {
	if !a.allowDNSPlan(w, r, false) {
		return
	}
	page, size, ok := dnsPlanPagination(r, 50)
	if !ok {
		a.fail(w, r, 422, "invalid_plan", "请检查计划详情分页参数")
		return
	}
	result, err := automation.GetDNSPlan(r.Context(), a.Store, principal(r), chi.URLParam(r, "id"), r.URL.Query().Get("kind"), page, size)
	if err != nil {
		a.planRecoveryError(w, r, err)
		return
	}
	send(w, http.StatusOK, result)
}

func (a *API) applyDNSPlan(w http.ResponseWriter, r *http.Request) {
	var q automation.DNSPlanApply
	if !a.allowDNSPlan(w, r, true) || !a.decode(w, r, &q) {
		return
	}
	id := chi.URLParam(r, "id")
	// The shared guard sends its own detailed challenge or error response.
	responded := errors.New("batch risk response sent")
	accepted, err := automation.SubmitDNSPlan(r.Context(), a.Store, principal(r), id, q, func(tx *database.Tx, impact automation.DNSPlanImpact) error {
		target := batchRiskTarget{Domain: impact.Target, Snapshot: impact.Snapshot, Revision: q.Version, JobID: impact.JobID}
		for _, change := range impact.Changes {
			target.Changes = append(target.Changes, batchRiskChange(change))
		}
		// Bind the exact reviewed request and projected mutations. The proof
		// and the new task ID change between challenge and confirmation.
		binding := q
		binding.RiskConfirmation = ""
		if !a.reserveBatchTx(w, r, tx, []batchRiskTarget{target}, []any{id, binding, target.Changes}, q.RiskConfirmation, nil) {
			return responded
		}
		return nil
	})
	if errors.Is(err, responded) {
		return
	}
	if err != nil {
		a.planRecoveryError(w, r, err)
		return
	}
	send(w, http.StatusAccepted, accepted)
}

func (a *API) reverseDNSPlan(w http.ResponseWriter, r *http.Request) {
	if !a.allowDNSPlan(w, r, true) || !a.decode(w, r, &struct{}{}) {
		return
	}
	accepted, err := automation.ReverseDNSPlan(r.Context(), a.Store, principal(r), chi.URLParam(r, "id"))
	if err != nil {
		a.planRecoveryError(w, r, err)
		return
	}
	send(w, http.StatusAccepted, accepted)
}
