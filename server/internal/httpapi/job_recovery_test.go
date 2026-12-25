package httpapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestWorkflowChildJobRequiresFullAdminWebSession(t *testing.T) {
	api := testAPI(t)
	admin, session, csrf := testUser(t, api, "admin")
	issued := requestAPI(api, "POST", "/api/v1/tokens", session, csrf, map[string]any{"name": "workflow", "scopes": []string{"admin", "dns:read", "dns:write"}, "days": 1})
	var credential struct{ Token string }
	if issued.Code != 201 || json.Unmarshal(issued.Body.Bytes(), &credential) != nil || credential.Token == "" {
		t.Fatal("unable to issue test token", issued.Code)
	}
	withToken := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+credential.Token)
		result := httptest.NewRecorder()
		api.Router.ServeHTTP(result, req)
		return result
	}
	for _, kind := range []string{"certificates", "deployments"} {
		resource, err := store.ID()
		if err != nil {
			t.Fatal(err)
		}
		job, err := api.Store.CreateJob(t.Context(), store.Job{Kind: kind, OwnerID: admin.ID, ResourceID: resource, Payload: json.RawMessage(`{"workflow_run_id":"run-1","workflow_node_id":2}`)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = api.Store.DB.Exec("UPDATE jobs SET state='failed' WHERE id=?", job.ID); err != nil {
			t.Fatal(err)
		}
		path := "/api/v1/jobs/" + job.ID
		if result := requestAPI(api, "GET", path, session, "", nil); result.Code != 200 {
			t.Fatal(kind, "administrator cannot inspect workflow child", result.Code)
		}
		if result := requestAPI(api, "POST", path+"/retry", session, csrf, nil); result.Code != 422 || !strings.Contains(result.Body.String(), "workflow_retry_unavailable") {
			t.Fatal(kind, "direct retry of failed child", result.Code, result.Body.String())
		}
		for _, suffix := range []string{"", "/logs", "/events", "/cancel", "/retry", "/reconcile"} {
			method := "GET"
			if suffix == "/cancel" || suffix == "/retry" || suffix == "/reconcile" {
				method = "POST"
			}
			if result := withToken(method, path+suffix); result.Code != 403 {
				t.Fatal(kind, "token access to workflow child", suffix, result.Code)
			}
		}
		current, err := api.Store.Job(t.Context(), job.ID)
		if err != nil || current.State != "failed" || current.CancelRequested {
			t.Fatal(kind, "workflow child modified", current.State, err)
		}
		standalone, err := api.Store.CreateJob(t.Context(), store.Job{Kind: kind, OwnerID: admin.ID, ResourceID: resource, Payload: json.RawMessage(`{"action":"execute"}`)})
		if err != nil {
			t.Fatal(err)
		}
		list := withToken("GET", "/api/v1/jobs?resource_id="+resource)
		var page struct{ Items []store.Job }
		if list.Code != 200 || json.Unmarshal(list.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].ID != standalone.ID {
			t.Fatal(kind, "expected only standalone job in token listing", list.Code)
		}
	}
}

func TestWorkflowChildDeploymentResolutionAndResume(t *testing.T) {
	fixture := newDeploymentAudit(t, 200, 403, "", "")
	post := func(path string, body, target any, expected int) {
		t.Helper()
		result := fixture.call("POST", path, body)
		if result.Code != expected || json.Unmarshal(result.Body.Bytes(), target) != nil {
			t.Fatal(path, result.Code, result.Body.String())
		}
	}
	certificate := fixture.load(fixture.cert.ID, &automation.CertificateData{})
	deployment := fixture.load(fixture.dep.ID, &automation.DeploymentData{})
	definition := automation.WorkflowDefinition{
		CertificateID: certificate.ID, CertificateVersion: certificate.ConfigVersion,
		Nodes: []automation.WorkflowNode{{ID: 1, Kind: "deploy", TargetID: deployment.ID, TargetVersion: deployment.ConfigVersion}},
	}
	var version automation.WorkflowVersion
	post("certificate-workflows", definition, &version, 201)
	path := "certificate-workflows/" + version.ID
	post(path+"/publish", automation.WorkflowPublishRequest{Revision: version.Revision}, &version, 200)
	var run automation.WorkflowRun
	post(path+"/run", automation.WorkflowRunRequest{Revision: version.Revision, RequestID: "deployment-review"}, &run, 202)
	job := fixture.execute()
	if job.State != "partial" || !workflowChildJob(job) {
		t.Fatal("expected a partially submitted workflow deployment", job.State)
	}
	observe := func(state string) automation.WorkflowRun {
		t.Helper()
		if queued := fixture.tick(); queued != 0 {
			t.Fatal("unexpected extra deployment", queued)
		}
		catalog, err := fixture.runner.Workflows(t.Context())
		if err != nil || len(catalog.Runs) != 1 || catalog.Runs[0].ID != run.ID || catalog.Runs[0].State != state {
			t.Fatal("expected workflow state", state, catalog.Runs, err)
		}
		return catalog.Runs[0]
	}
	paused := observe("paused")
	resume := "certificate-workflow-runs/" + run.ID + "/resume"
	request := automation.WorkflowRevisionRequest{Revision: paused.Revision}
	if response := fixture.call("POST", resume, request); response.Code != 409 {
		t.Fatal("unresolved deployment resumed", response.Code, response.Body.String())
	}
	fixture.resolve(job.ID, "confirmed_no_write", 409)
	fixture.resolve(job.ID, "confirmed_success", 200)
	post(resume, request, &run, 200)
	finished := observe("succeeded")
	if len(finished.Steps) != 1 || finished.Steps[0].JobID != job.ID || fixture.calls.Load() != 2 {
		t.Fatal("resumed deployment did not preserve the original submission", finished.Steps, fixture.calls.Load())
	}
}

func TestBatchRecoveryConfirmsObservedWithoutRemoteMutation(t *testing.T) {
	f := newLegacyFixture(t)
	a := f.a
	ctx := context.Background()
	u, token, csrf := testUser(t, a, "admin")
	// Fixture provider exposes exactly one matching record; recovery only reads.
	domain := f.domain.ID
	provider := f.provider
	a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return provider, nil }
	page, _ := provider.ListRecords(ctx, dns.ListOptions{})
	payload, _ := json.Marshal(map[string]any{"domain_ids": []string{domain}, "operation": "create", "records": page.Rows})
	j, err := a.Store.CreateJob(ctx, store.Job{Kind: "record_batch", OwnerID: u.ID, DomainID: domain, Payload: payload, Total: 1, Submission: store.Submission(store.Principal{User: u})})
	if err != nil {
		t.Fatal(err)
	}
	submittedID := j.ID
	t.Cleanup(func() { a.Store.DB.Exec("DELETE FROM jobs WHERE id=?", submittedID) })
	j, err = a.Store.ClaimJob(ctx, "recovery-fixture", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if j.ID != submittedID {
		t.Fatalf("claimed another test's job: got %s (%s), want %s", j.ID, j.Kind, submittedID)
	}
	if err = a.Store.SaveJobItem(ctx, j, store.JobItem{Index: 0, State: "unknown", Detail: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err = a.Store.CompleteJob(ctx, j, "unknown", nil, "result_unknown", "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	w := requestAPI(a, "POST", "/api/v1/jobs/"+j.ID+"/reconcile", token, csrf, map[string]any{})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	items, err := a.Store.JobItems(ctx, j.ID)
	if err != nil || len(items) != 1 || items[0].State != "succeeded" {
		t.Fatal("observation not confirmed", err)
	}
	w = requestAPI(a, "POST", "/api/v1/jobs/"+j.ID+"/retry", token, csrf, map[string]any{})
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	items, _ = a.Store.JobItems(ctx, j.ID)
	if items[0].State != "succeeded" {
		t.Fatal("successful item erased")
	}
	if provider.writes != 0 {
		t.Fatal("recovery mutated supplier")
	}
}

func TestBatchRecoveryKeepsAmbiguousUnknownAndRejectsUnrelatedUser(t *testing.T) {
	f := newLegacyFixture(t)
	a := f.a
	ctx := context.Background()
	u, token, csrf := testUser(t, a, "admin")
	_, other, otherCSRF := testUser(t, a, "restricted")
	a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return f.provider, nil }
	payload, _ := json.Marshal(map[string]any{"domain_ids": []string{f.domain.ID}, "operation": "create", "records": []dns.Record{{Name: "www", Type: "A", Value: "192.0.2.99", TTL: 600, Line: "default", Enabled: true}}})
	j, e := a.Store.CreateJob(ctx, store.Job{Kind: "record_batch", OwnerID: u.ID, DomainID: f.domain.ID, Payload: payload, Total: 1, Submission: store.Submission(store.Principal{User: u})})
	if e != nil {
		t.Fatal(e)
	}
	submittedID := j.ID
	t.Cleanup(func() { a.Store.DB.Exec("DELETE FROM jobs WHERE id=?", submittedID) })
	j, e = a.Store.ClaimJob(ctx, "unknown", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if j.ID != submittedID {
		t.Fatalf("claimed another test's job: got %s (%s), want %s", j.ID, j.Kind, submittedID)
	}
	if e = a.Store.SaveJobItem(ctx, j, store.JobItem{Index: 0, State: "unknown", Detail: json.RawMessage(`{}`)}); e != nil {
		t.Fatal(e)
	}
	if e = a.Store.CompleteJob(ctx, j, "unknown", nil, "result_unknown", "", time.Time{}); e != nil {
		t.Fatal(e)
	}
	for _, action := range []string{"retry", "reconcile"} {
		w := requestAPI(a, "POST", "/api/v1/jobs/"+j.ID+"/"+action, other, otherCSRF, map[string]any{})
		if w.Code != 403 {
			t.Fatal("unauthorized recovery", action, w.Code)
		}
	}
	w := requestAPI(a, "POST", "/api/v1/jobs/"+j.ID+"/retry", token, csrf, map[string]any{})
	if w.Code != 409 {
		t.Fatal("unknown replay queued", w.Code, w.Body.String())
	}
	items, e := a.Store.JobItems(ctx, j.ID)
	if e != nil || len(items) != 1 || items[0].State != "unknown" || f.provider.writes != 0 {
		t.Fatal("unknown intent changed", e)
	}
}
