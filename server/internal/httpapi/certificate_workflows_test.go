package httpapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestCertificateWorkflowAPI(t *testing.T) {
	a := testAPI(t)
	u, session, csrf := testUser(t, a, "admin")
	_, other, _ := testUser(t, a, "restricted")
	ctx := context.Background()
	const base = "/api/v1/certificate-workflows"
	if w := requestAPI(a, "GET", base, other, "", nil); w.Code != 403 {
		t.Fatal("restricted user", w.Code)
	}
	if w := requestAPI(a, "POST", base, session, "", nil); w.Code != 403 {
		t.Fatal("missing CSRF", w.Code)
	}
	token, err := store.ID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Store.DB.Exec(`INSERT INTO api_tokens(id,user_id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?, 'test',?, '["admin"]',UTC_TIMESTAMP(6),?)`, token, u.ID, cryptobox.Hash(token), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", base, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	a.Router.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("token allowed", w.Code)
	}
	req = httptest.NewRequest("GET", base, nil)
	req = req.WithContext(context.WithValue(ctx, contextKey{}, store.Principal{User: u, DomainID: "limited"}))
	w = httptest.NewRecorder()
	a.listCertificateWorkflows(w, req)
	if w.Code != 403 {
		t.Fatal("quick session allowed")
	}
	cert, err := a.Store.SaveObject(ctx, store.Object{Kind: "certificates", Name: "test", OwnerID: u.ID, Active: true, Data: json.RawMessage(`{"private_key":"sensitive-material"}`)}, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Store.DB.Exec("DELETE FROM certificate_workflow_runs WHERE certificate_id=?", cert.ID)
		a.Store.DB.Exec("DELETE FROM certificate_workflows WHERE certificate_id=?", cert.ID)
	})
	request := func(path string, in any, expected int, out any) {
		t.Helper()
		method := "POST"
		if in == nil {
			method = "GET"
		}
		rr := requestAPI(a, method, path, session, csrf, in)
		if rr.Code != expected || strings.Contains(rr.Body.String(), "sensitive-") {
			t.Fatalf("%s: %d, %s", path, rr.Code, rr.Body.String())
		}
		if out != nil {
			if e := json.Unmarshal(rr.Body.Bytes(), out); e != nil {
				t.Fatal(e)
			}
		}
	}
	invalid := map[string]any{"certificate_id": cert.ID, "certificate_version": cert.ConfigVersion, "nodes": []any{map[string]any{"id": 1, "kind": "wait", "seconds": 2, "script": "not allowed"}}}
	request(base, invalid, 400, nil)
	d := automation.WorkflowDefinition{CertificateID: cert.ID, CertificateVersion: cert.ConfigVersion, Nodes: []automation.WorkflowNode{{ID: 1, Kind: "wait", Seconds: 120}}}
	var preview automation.WorkflowPreview
	request(base+"/preview", d, 200, &preview)
	if len(preview.Steps) != 1 {
		t.Fatal(preview)
	}
	var v automation.WorkflowVersion
	request(base, d, 201, &v)
	if v.State != "draft" {
		t.Fatal(v)
	}
	path := base + "/" + v.ID
	request(path+"/publish", map[string]any{"revision": v.Revision, "automatic": true}, 400, nil)
	request(path+"/publish", map[string]any{"revision": v.Revision}, 200, &v)
	request(path+"/publish", map[string]any{"revision": v.Revision - 1}, 409, nil)
	var run automation.WorkflowRun
	start := map[string]any{"revision": v.Revision, "request_id": "workflow-request"}
	request(path+"/run", start, 202, &run)
	var replay automation.WorkflowRun
	request(path+"/run", start, 202, &replay)
	if run.ID != replay.ID || run.Version != 1 {
		t.Fatal("duplicate run")
	}
	request(path+"/disable", map[string]any{"revision": v.Revision}, 409, nil)
	control := "/api/v1/certificate-workflow-runs/" + run.ID
	request(control+"/pause", map[string]any{"revision": run.Revision}, 200, &run)
	if run.State != "held" {
		t.Fatal(run.State)
	}
	request(control+"/resume", map[string]any{"revision": run.Revision - 1}, 409, nil)
	request(control+"/resume", map[string]any{"revision": run.Revision}, 200, &run)
	if run.State != "running" {
		t.Fatal(run.State)
	}
	request("/api/v1/certificate-workflow-runs/"+run.ID+"/cancel", map[string]any{"revision": run.Revision}, 200, &run)
	if run.State != "cancelled" {
		t.Fatal(run.State)
	}
	request(path+"/disable", map[string]any{"revision": v.Revision}, 200, &v)
	if v.State != "disabled" {
		t.Fatal(v.State)
	}
	request(base, nil, 200, nil)
}
