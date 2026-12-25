package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cluster"
	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestClusterPolicyAdministratorAndRetirement(t *testing.T) {
	a := testAPI(t)
	ctx := t.Context()
	u, session, csrf := testUser(t, a, "admin")
	_, restricted, other := testUser(t, a, "restricted")
	account, err := a.Store.SaveAccount(ctx, store.Account{Name: "Fixture", Provider: "cloudflare", Config: map[string]string{}}, true)
	if err != nil {
		t.Fatal(err)
	}
	d, err := a.Store.AddDomain(ctx, store.Domain{AccountID: account.ID, ProviderDomainID: "fixture", Name: "example.test", ASCIIName: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Store.DB.Exec("DELETE FROM jobs WHERE owner_id=?", u.ID)
		a.Store.DB.Exec("DELETE FROM cluster_sync_policies WHERE domain_id=?", d.ID)
		a.Store.DB.Exec("DELETE FROM domains WHERE id=?", d.ID)
		a.Store.DB.Exec("DELETE FROM provider_accounts WHERE id=?", account.ID)
	})
	const path = "/api/v1/cluster-sync-policies"
	body := map[string]string{"name": "Fixture", "endpoint": "https://api.example.test", "namespace": "apps", "suffix": "team.example.test", "domain_id": d.ID, "token": "private-fixture-identity"}
	call := func(method, url, token, key string, data any, status int) string {
		t.Helper()
		w := requestAPI(a, method, path+url, token, key, data)
		response := w.Body.String()
		if w.Code != status || strings.Contains(response, "private-fixture") {
			t.Fatalf("%s %s: %d %s", method, url, w.Code, response)
		}
		return response
	}
	call("POST", "", session, "", body, 403)
	call("GET", "", restricted, other, nil, 403)
	call("POST", "", restricted, other, body, 403)
	if _, err = a.Store.DB.Exec("UPDATE domains SET quicklogin_enabled=TRUE WHERE id=?", d.ID); err != nil {
		t.Fatal(err)
	}
	quick, key, err := a.Store.CreateSession(ctx, u, d.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	call("GET", "", quick, key, nil, 403)
	apiID, _ := store.ID()
	apiKey, _ := store.ID()
	if _, err = a.Store.DB.Exec(`INSERT INTO api_tokens(id,user_id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?,'fixture',?,'["*"]',UTC_TIMESTAMP(6),?)`, apiID, u.ID, cryptobox.Hash(apiKey), time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	w := httptest.NewRecorder()
	a.Router.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("admin token %d %s", w.Code, w.Body.String())
	}
	body["suffix"] = "badexample.test"
	call("POST", "", session, csrf, body, 422)
	body["suffix"] = "team.example.test"
	var response struct{ Policy cluster.Policy }
	raw := call("POST", "", session, csrf, body, 201)
	if err = json.Unmarshal([]byte(raw), &response); err != nil || response.Policy.Mode != "preview" || response.Policy.NextRunAt != "" {
		t.Fatal(raw)
	}
	id := response.Policy.ID
	prefix := "/" + id
	call("GET", "", session, csrf, nil, 200)
	call("GET", prefix, session, csrf, nil, 200)
	call("POST", prefix+"/mode", session, csrf, map[string]any{"version": 1, "mode": "enabled"}, 409)
	call("POST", prefix+"/plan", session, csrf, map[string]any{"version": 1, "scan_id": "wrong"}, 409)
	call("POST", prefix+"/scan", session, csrf, map[string]int{"version": 1}, 202)
	call("POST", prefix+"/scan", session, csrf, map[string]int{"version": 1}, 409)
	call("POST", prefix+"/mode", session, csrf, map[string]any{"version": 1, "mode": "paused"}, 200)
	call("POST", prefix+"/scan", session, csrf, map[string]int{"version": 2}, 409)
	call("POST", prefix+"/credentials", session, csrf, map[string]any{"version": 2, "token": "private-fixture-new"}, 200)
	p, err := cluster.Get(ctx, a.Store, id)
	if err != nil || p.Mode != "preview" || p.Version != 3 || p.Credentials.Token != "private-fixture-new" {
		t.Fatal("rotation failed", err)
	}
	call("POST", prefix+"/mode", session, csrf, map[string]any{"version": 2, "mode": "watch"}, 409)
	call("POST", prefix+"/mode", session, csrf, map[string]any{"version": 3, "mode": "retired"}, 200)
	call("POST", prefix+"/mode", session, csrf, map[string]any{"version": 4, "mode": "preview"}, 409)
	p, err = cluster.Get(ctx, a.Store, id)
	if err != nil || p.Credentials.Token != "" || p.NextRunAt != "" {
		t.Fatal("retirement retained identity", err)
	}
}
