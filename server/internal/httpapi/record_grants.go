package httpapi

import (
	"errors"
	"net/http"

	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func init() {
	registerFeatureRoutes(func(a *API, r chi.Router) {
		r.Get("/users/{id}/record-grants/{domain}", a.readRecordGrants)
		r.Put("/users/{id}/record-grants/{domain}", a.replaceRecordGrants)
	})
}

// ReplaceRecordGrantsRequest replaces one filter. Empty rules deny all records
// unless the editor explicitly requests a return to the domain baseline.
type ReplaceRecordGrantsRequest struct {
	Revision      string                  `json:"revision"`
	Rules         []store.RecordGrantRule `json:"rules"`
	RestoreDomain bool                    `json:"restore_domain,omitempty"`
}

func (a *API) grantEditor(w http.ResponseWriter, r *http.Request) bool {
	if principal(r).Token {
		a.fail(w, r, 403, "forbidden", "请在管理员会话内修改子域授权")
		return false
	}
	return a.admin(w, r)
}
func (a *API) readRecordGrants(w http.ResponseWriter, r *http.Request) {
	if !a.grantEditor(w, r) {
		return
	}
	state, err := a.Store.RecordGrants(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "domain"))
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, http.StatusOK, state)
}
func (a *API) replaceRecordGrants(w http.ResponseWriter, r *http.Request) {
	if !a.grantEditor(w, r) {
		return
	}
	var req ReplaceRecordGrantsRequest
	if !a.decode(w, r, &req) {
		return
	}
	if req.Revision == "" {
		a.fail(w, r, 400, "invalid_grant", "请先读取当前授权版本")
		return
	}
	state, err := a.Store.ReplaceRecordGrants(r.Context(), principal(r), chi.URLParam(r, "id"), chi.URLParam(r, "domain"), req.Revision, req.Rules, req.RestoreDomain, middleware.GetReqID(r.Context()))
	if errors.Is(err, store.ErrInvalidRecordGrant) {
		a.fail(w, r, 400, "invalid_grant", "请检查主机、类型和动作。通配符仅支持精确匹配，所有规则需包含读取权限")
		return
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, http.StatusOK, state)
}
