package httpapi

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func (a *API) objectListMetadata(r *http.Request, items []store.Object) error {
	accounts := map[string]store.Object{}
	certificates := map[string]store.Object{}
	for _, kind := range []string{"issuer_accounts", "deploy_accounts", "certificates"} {
		values, err := a.Store.Objects(r.Context(), kind)
		if err != nil {
			return err
		}
		for _, value := range values {
			if kind == "certificates" {
				certificates[value.ID] = value
			} else {
				accounts[value.ID] = value
			}
		}
	}
	for i, o := range items {
		var data map[string]any
		if err := json.Unmarshal(o.Data, &data); err != nil {
			return err
		}
		if account, ok := accounts[strValue(data["account_id"])]; ok {
			var info map[string]any
			if err := json.Unmarshal(account.Data, &info); err != nil {
				return err
			}
			data["provider"] = info["provider"]
		}
		if cert, ok := certificates[strValue(data["certificate_id"])]; ok {
			var info map[string]any
			if err := json.Unmarshal(cert.Data, &info); err != nil {
				return err
			}
			data["domains"] = info["domains"]
		}
		if o.DomainID != "" {
			d, err := a.Store.Domain(r.Context(), o.DomainID)
			if err != nil && err != sql.ErrNoRows {
				return err
			}
			if err == nil {
				data["domain_name"] = d.Name
			}
		}
		if o.Kind == "deployments" || o.Kind == "optimizations" || o.Kind == "certificates" {
			var state string
			if err := a.Store.DB.QueryRowContext(r.Context(), "SELECT state FROM jobs WHERE resource_id=? ORDER BY created_at DESC,id DESC LIMIT 1", o.ID).Scan(&state); err != nil && err != sql.ErrNoRows {
				return err
			}
			if o.Kind == "deployments" && state == "" && strValue(data["deployed_fingerprint"]) != "" {
				state = "succeeded"
			}
			data["job_state"] = state
			if o.Kind == "deployments" || o.Kind == "optimizations" {
				data["status"] = state
			}
		}
		raw, err := json.Marshal(data)
		if err != nil {
			return err
		}
		items[i].Data = raw
	}
	return nil
}
