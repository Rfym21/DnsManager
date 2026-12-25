package httpapi

import (
	"errors"
	"net/http"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/go-chi/chi/v5"
)

func init() {
	registerFeatureRoutes(func(a *API, r chi.Router) {
		r.Get("/certificate-workflows", a.listCertificateWorkflows)
		r.Post("/certificate-workflows", a.createCertificateWorkflow)
		r.Post("/certificate-workflows/preview", a.previewCertificateWorkflow)
		r.Post("/certificate-workflows/{id}/publish", a.publishCertificateWorkflow)
		r.Post("/certificate-workflows/{id}/disable", a.disableCertificateWorkflow)
		r.Post("/certificate-workflows/{id}/run", a.runCertificateWorkflow)
		r.Post("/certificate-workflow-runs/{id}/pause", a.pauseCertificateWorkflow)
		r.Post("/certificate-workflow-runs/{id}/resume", a.resumeCertificateWorkflow)
		r.Post("/certificate-workflow-runs/{id}/cancel", a.cancelCertificateWorkflow)
	})
}

func (a *API) workflowRunner(w http.ResponseWriter, r *http.Request) *automation.Runner {
	if !a.admin(w, r) {
		return nil
	}
	if principal(r).Token || principal(r).DomainID != "" {
		a.fail(w, r, 403, "forbidden", "证书工作流仅允许管理员交互会话")
		return nil
	}
	return &automation.Runner{Store: a.Store}
}
func (a *API) workflowResponse(w http.ResponseWriter, r *http.Request, status int, result any, err error) {
	var problem automation.WorkflowError
	if errors.As(err, &problem) {
		a.fail(w, r, 400, "invalid_workflow", problem.Error())
		return
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, status, result)
}
func (a *API) listCertificateWorkflows(w http.ResponseWriter, r *http.Request) {
	runner := a.workflowRunner(w, r)
	if runner == nil {
		return
	}
	out, err := runner.Workflows(r.Context())
	a.workflowResponse(w, r, 200, out, err)
}
func (a *API) createCertificateWorkflow(w http.ResponseWriter, r *http.Request) {
	runner := a.workflowRunner(w, r)
	var in automation.WorkflowDefinition
	if runner == nil || !a.decode(w, r, &in) {
		return
	}
	out, err := runner.CreateWorkflow(r.Context(), principal(r), in)
	a.workflowResponse(w, r, 201, out, err)
}
func (a *API) previewCertificateWorkflow(w http.ResponseWriter, r *http.Request) {
	runner := a.workflowRunner(w, r)
	var in automation.WorkflowDefinition
	if runner == nil || !a.decode(w, r, &in) {
		return
	}
	out, err := runner.PreviewWorkflow(r.Context(), in)
	a.workflowResponse(w, r, 200, out, err)
}
func (a *API) publishCertificateWorkflow(w http.ResponseWriter, r *http.Request) {
	a.changeWorkflowVersion(w, r, false)
}
func (a *API) disableCertificateWorkflow(w http.ResponseWriter, r *http.Request) {
	a.changeWorkflowVersion(w, r, true)
}
func (a *API) changeWorkflowVersion(w http.ResponseWriter, r *http.Request, disable bool) {
	runner := a.workflowRunner(w, r)
	var in automation.WorkflowPublishRequest
	if runner == nil || !a.decode(w, r, &in) {
		return
	}
	out, err := runner.PublishWorkflow(r.Context(), principal(r), chi.URLParam(r, "id"), in, disable)
	a.workflowResponse(w, r, 200, out, err)
}
func (a *API) runCertificateWorkflow(w http.ResponseWriter, r *http.Request) {
	runner := a.workflowRunner(w, r)
	var in automation.WorkflowRunRequest
	if runner == nil || !a.decode(w, r, &in) {
		return
	}
	out, err := runner.StartWorkflow(r.Context(), principal(r), chi.URLParam(r, "id"), in)
	a.workflowResponse(w, r, 202, out, err)
}
func (a *API) pauseCertificateWorkflow(w http.ResponseWriter, r *http.Request) {
	a.changeWorkflowRun(w, r, "pause")
}
func (a *API) resumeCertificateWorkflow(w http.ResponseWriter, r *http.Request) {
	a.changeWorkflowRun(w, r, "resume")
}
func (a *API) cancelCertificateWorkflow(w http.ResponseWriter, r *http.Request) {
	a.changeWorkflowRun(w, r, "cancel")
}
func (a *API) changeWorkflowRun(w http.ResponseWriter, r *http.Request, action string) {
	runner := a.workflowRunner(w, r)
	var in automation.WorkflowRevisionRequest
	if runner == nil || !a.decode(w, r, &in) {
		return
	}
	out, err := runner.ControlWorkflow(r.Context(), principal(r), chi.URLParam(r, "id"), in.Revision, action)
	a.workflowResponse(w, r, 200, out, err)
}
