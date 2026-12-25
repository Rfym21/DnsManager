package httpapi

import (
	"errors"
	"net/http"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/go-chi/chi/v5"
)

func init() {
	registerFeatureRoutes(func(a *API, r chi.Router) {
		r.Get("/deployments/{id}/checks", a.deploymentChecks)
		r.Put("/deployments/{id}/checks", a.configureDeploymentChecks)
		r.Post("/deployments/{id}/checks", a.recheckDeployment)
	})
}

// RecheckDeploymentRequest only references a stored policy and receipt.
type RecheckDeploymentRequest struct {
	Version   int64  `json:"version"`
	ReceiptID string `json:"receipt_id"`
}

// RecheckDeploymentResponse locates the read-only check and its queued job.
type RecheckDeploymentResponse struct {
	JobID   string `json:"job_id"`
	CheckID string `json:"check_id"`
}

func (a *API) deploymentChecks(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	view, err := automation.DeploymentChecks(r.Context(), a.Store, chi.URLParam(r, "id"))
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, view)
}

func (a *API) checkError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, automation.ErrCheckPolicy) {
		a.fail(w, r, 422, "invalid_check_policy", automation.ErrCheckPolicy.Error())
		return
	}
	a.internal(w, r, err)
}

func (a *API) configureDeploymentChecks(w http.ResponseWriter, r *http.Request) {
	var req automation.CertificateCheckPolicy
	if !a.admin(w, r) || !a.decode(w, r, &req) {
		return
	}
	view, err := automation.ConfigureDeploymentChecks(r.Context(), a.Store, principal(r), chi.URLParam(r, "id"), req)
	if err != nil {
		a.checkError(w, r, err)
		return
	}
	send(w, 200, view)
}

func (a *API) recheckDeployment(w http.ResponseWriter, r *http.Request) {
	var req RecheckDeploymentRequest
	if !a.admin(w, r) || !a.decode(w, r, &req) {
		return
	}
	if req.Version <= 0 || req.ReceiptID == "" {
		a.fail(w, r, 422, "invalid_check_receipt", "请选择已保存的核验配置与部署回执")
		return
	}
	job, err := automation.RecheckDeployment(r.Context(), a.Store, principal(r), chi.URLParam(r, "id"), req.Version, req.ReceiptID)
	if err != nil {
		a.checkError(w, r, err)
		return
	}
	send(w, 202, RecheckDeploymentResponse{JobID: job.ID, CheckID: job.ResourceID})
}
