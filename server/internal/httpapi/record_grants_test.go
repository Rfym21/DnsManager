package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/xuri/excelize/v2"
)

type delegatedFixture struct {
	legacyFixture
	providerView                                    *changeNameFixture
	adminToken, adminCSRF, token, csrf, path, grant string
	state                                           store.RecordGrantState
}

func newDelegatedFixture(t *testing.T) *delegatedFixture {
	t.Helper()
	ctx := t.Context()
	f := &delegatedFixture{legacyFixture: newLegacyFixture(t)}
	f.providerView = &changeNameFixture{legacyDNSFixture: f.provider, records: []dns.Record{
		{ID: "hidden", Name: "notdev", Type: "A", Value: "192.0.2.80", TTL: 60, Enabled: true},
		{ID: "allowed", Name: "dev", Type: "A", Value: "192.0.2.10", TTL: 60, Enabled: true, Metadata: json.RawMessage([]byte("{\"private\":\"internal\"}"))},
		{ID: "other", Name: "dev", Type: "TXT", Value: "hidden-token", TTL: 60, Enabled: true},
		{ID: "child", Name: "www.dev", Type: "A", Value: "192.0.2.11", TTL: 60, Enabled: true},
	}}
	f.a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return f.providerView, nil }
	var err error
	f.adminToken, f.adminCSRF, err = f.a.Store.CreateSession(ctx, f.admin, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.token, f.csrf, err = f.a.Store.CreateSession(ctx, f.restricted, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.path = "/api/v1/domains/" + f.domain.ID
	f.grant = "/api/v1/users/" + f.restricted.ID + "/record-grants/" + f.domain.ID
	read := requestAPI(f.a, "GET", f.grant, f.adminToken, "", nil)
	if read.Code != 200 || json.Unmarshal(read.Body.Bytes(), &f.state) != nil || f.state.Restricted || f.state.Revision == "" {
		t.Fatalf("read grants %d %s", read.Code, read.Body.String())
	}
	f.save(t, []store.RecordGrantRule{{Name: "dev", Subtree: true, Types: []string{"A"}, Actions: []string{"read", "create", "update", "delete"}}}, false)
	return f
}
func (f *delegatedFixture) save(t *testing.T, rules []store.RecordGrantRule, restore bool) {
	t.Helper()
	req := ReplaceRecordGrantsRequest{Revision: f.state.Revision, Rules: rules, RestoreDomain: restore}
	out := requestAPI(f.a, "PUT", f.grant, f.adminToken, f.adminCSRF, req)
	if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &f.state) != nil || f.state.Restricted == restore || f.state.Revision == req.Revision {
		t.Fatalf("save grants: %d %s", out.Code, out.Body.String())
	}
}
func (f *delegatedFixture) call(t *testing.T, method, path string, body any, status int) *httptest.ResponseRecorder {
	t.Helper()
	out := requestAPI(f.a, method, path, f.token, f.csrf, body)
	if out.Code != status {
		t.Fatalf("%s %s got %d want %d: %s", method, path, out.Code, status, out.Body.String())
	}
	return out
}
func requireRecordPrivacy(t *testing.T, raw string) {
	t.Helper()
	for _, k := range []string{"notdev", "192.0.2.80", "hidden-token", "internal"} {
		if strings.Contains(raw, k) {
			t.Fatalf("hidden data %s in %s", k, raw)
		}
	}
}

func TestRecordGrantRESTAndExport(t *testing.T) {
	f := newDelegatedFixture(t)
	path := f.path + "/records"
	for _, tc := range []struct {
		query string
		total int
		first string
	}{{"", 2, "allowed"}, {"?page_size=1&page=2", 2, "child"}, {"?search=notdev", 0, ""}, {"?type=TXT", 0, ""}, {"?name=www.dev", 1, "child"}} {
		out := f.call(t, "GET", path+tc.query, nil, 200)
		requireRecordPrivacy(t, out.Body.String())
		var data struct {
			Items      []dns.Record
			Pagination struct{ Total int }
		}
		if json.Unmarshal(out.Body.Bytes(), &data) != nil || data.Pagination.Total != tc.total || tc.total > 0 && (len(data.Items) == 0 || data.Items[0].ID != tc.first) {
			t.Fatal(out.Body.String())
		}
	}
	f.call(t, "GET", path+"/hidden", nil, 404)
	f.call(t, "GET", path+"/missing", nil, 404)
	f.call(t, "GET", path+"/allowed", nil, 200)
	for _, suffix := range []string{"/record-logs", "/record-groups", "/weights"} {
		f.call(t, "GET", f.path+suffix, nil, 422)
	}
	details := f.call(t, "GET", f.path, nil, 200)
	if !strings.Contains(details.Body.String(), "dns:restricted") || strings.Contains(details.Body.String(), f.domain.ProviderDomainID) {
		t.Fatal(details.Body.String())
	}
	export := f.call(t, "GET", f.path+"/records-export", nil, 200)
	var file struct {
		Content []byte
		Total   int
	}
	if err := json.Unmarshal(export.Body.Bytes(), &file); err != nil || file.Total != 2 {
		t.Fatal("export metadata", err, file.Total)
	}
	book, err := excelize.OpenReader(bytes.NewReader(file.Content))
	if err != nil {
		t.Fatal(err)
	}
	defer book.Close()
	rows, err := book.GetRows("Sheet1")
	if err != nil || len(rows) != 3 {
		t.Fatal(err, rows)
	}
	content, _ := json.Marshal(rows)
	requireRecordPrivacy(t, string(content))
	forged := dns.Record{Name: "dev", Type: "A", Value: "192.0.2.9", TTL: 60, Enabled: true}
	f.call(t, "PATCH", path+"/hidden", forged, 404)
	f.call(t, "DELETE", path+"/hidden", nil, 404)
	f.call(t, "PUT", path+"/child/status", map[string]bool{"enabled": false}, 403)
	forged.Name = "notdev"
	f.call(t, "PATCH", path+"/allowed", forged, 403)
	f.call(t, "POST", path, forged, 403)
	forged.Name = "www.dev"
	forged.Enabled = false
	f.call(t, "PATCH", path+"/allowed", forged, 403)
	if f.provider.writes != 0 {
		t.Fatal("unexpected provider write")
	}
	forged.Enabled = true
	f.call(t, "PATCH", path+"/allowed", forged, 200)
	f.call(t, "POST", path, forged, 200)
	f.call(t, "DELETE", path+"/child", nil, 200)
	if f.provider.writes != 3 {
		t.Fatal(f.provider.writes)
	}
	if err = f.a.Store.Audit(t.Context(), f.restricted.ID, "record.create", "record", "hidden", f.domain.ID, "", map[string]string{"name": "notdev"}); err != nil {
		t.Fatal(err)
	}
	requireRecordPrivacy(t, f.call(t, "GET", "/api/v1/audit", nil, 200).Body.String())
}
func TestRecordGrantEditorScopeAndRollback(t *testing.T) {
	f := newDelegatedFixture(t)
	ctx := t.Context()
	p := store.Principal{User: f.restricted}
	s := f.a.Store
	for _, scope := range []string{"dns:read", "dns:write"} {
		if ok, err := s.CanDomain(ctx, p, f.domain.ID, scope); err != nil || ok {
			t.Fatal(scope, ok, err)
		}
	}
	whole, err := s.Domains(ctx, p)
	if err != nil || len(whole) > 0 {
		t.Fatal(whole, err)
	}
	allowed, err := s.RecordDomains(ctx, p)
	if err != nil || len(allowed) != 1 || allowed[0].ID != f.domain.ID {
		t.Fatal(allowed, err)
	}
	p.Token = true
	p.Scopes = []string{"dns:read"}
	if ok, _ := s.CanRecord(ctx, p, f.domain.ID, "dev", "A", "update"); ok {
		t.Fatal("read token allowed write")
	}
	p.Token = false
	p.DomainID = f.domain.ID
	if ok, _ := s.CanRecord(ctx, p, f.domain.ID, "dev", "A", "read"); ok {
		t.Fatal("stale quicklogin can read records")
	}
	p.DomainID = ""
	f.call(t, "GET", f.grant, nil, 403)
	f.call(t, "PUT", f.grant, ReplaceRecordGrantsRequest{Revision: f.state.Revision, RestoreDomain: true, Rules: []store.RecordGrantRule{}}, 403)
	if out := requestAPI(f.a, "PUT", f.grant, f.adminToken, f.adminCSRF, ReplaceRecordGrantsRequest{Revision: "stale", Rules: []store.RecordGrantRule{}}); out.Code != 409 {
		t.Fatal(out.Code, out.Body.String())
	}
	acc, err := s.SaveAccount(ctx, store.Account{Name: "duplicate", Provider: "cloudflare", Config: map[string]string{}}, true)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.AddDomain(ctx, store.Domain{AccountID: acc.ID, Name: f.domain.Name, ASCIIName: f.domain.ASCIIName, ProviderDomainID: "second"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.DB.Exec("DELETE FROM domains WHERE id=?", second.ID)
		s.DB.Exec("DELETE FROM provider_accounts WHERE id=?", acc.ID)
	})
	f.call(t, "GET", "/api/v1/domains/"+second.ID+"/records", nil, 403)
	f.save(t, []store.RecordGrantRule{}, false)
	out := requestAPI(f.a, "PUT", "/api/v1/users/"+p.User.ID+"/grants", f.adminToken, f.adminCSRF, map[string]any{"items": []Grant{{DomainID: f.domain.ID, Permissions: []string{"dns:read", "dns:write"}}}})
	if out.Code != 200 {
		t.Fatal(out.Code, out.Body.String())
	}
	var raw string
	if err = s.DB.QueryRow("SELECT permissions FROM domain_grants WHERE user_id=? AND domain_id=?", p.User.ID, f.domain.ID).Scan(&raw); err != nil || strings.Contains(raw, "dns:") {
		t.Fatal("rollback privilege amplification", raw, err)
	}
	f.call(t, "GET", f.path+"/records", nil, 403)
	f.state, err = s.RecordGrants(ctx, p.User.ID, f.domain.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.save(t, []store.RecordGrantRule{}, true)
	if ok, err := s.CanDomain(ctx, p, f.domain.ID, "dns:write"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	f.call(t, "GET", f.path+"/records/hidden", nil, 200)
}

func TestRecordGrantLegacyMCPAndToken(t *testing.T) {
	f := newDelegatedFixture(t)
	legacy := legacyRequest(f.a, "/api/record/data/21", "2", nil)
	requireRecordPrivacy(t, legacy.Body.String())
	if !strings.Contains(legacy.Body.String(), "192.0.2.10") || !strings.Contains(legacy.Body.String(), "\"total\":2") {
		t.Fatal(legacy.Body.String())
	}
	legacyRequest(f.a, "/api/record/delete/21", "2", url.Values{"recordid": {"hidden"}})
	if f.provider.writes != 0 {
		t.Fatal("legacy edited hidden record")
	}
	legacyRequest(f.a, "/api/record/delete/21", "2", url.Values{"recordid": {"child"}})
	if f.provider.writes != 1 {
		t.Fatal("legacy denied visible record")
	}
	issue := f.call(t, "POST", "/api/v1/tokens", map[string]any{"name": "test", "days": 1, "scopes": []string{"dns:read", "dns:write"}}, 201)
	var credential struct{ Token string }
	if json.Unmarshal(issue.Body.Bytes(), &credential) != nil || credential.Token == "" {
		t.Fatal("credential missing")
	}
	rpc := func(tool, action, id string) string {
		args := map[string]string{"domain_id": f.domain.ID, "action": action}
		if id != "" {
			args["record_id"] = id
		}
		data, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
		r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(data))
		r.Header.Set("Authorization", "Bearer "+credential.Token)
		w := httptest.NewRecorder()
		f.a.Router.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	raw := rpc("record_query", "list", "")
	requireRecordPrivacy(t, raw)
	if !strings.Contains(raw, "192.0.2.10") {
		t.Fatal(raw)
	}
	if raw = rpc("record_manage", "delete", "hidden"); !strings.Contains(raw, "\"isError\":true") || f.provider.writes != 1 {
		t.Fatal(raw)
	}
	if raw = rpc("record_manage", "delete", "allowed"); !strings.Contains(raw, "\"isError\":false") || f.provider.writes != 2 {
		t.Fatal(raw)
	}
	f.save(t, []store.RecordGrantRule{}, false)
	if raw = rpc("record_query", "list", ""); strings.Contains(raw, "192.0.2.10") {
		t.Fatal("revoked token saw records")
	}
}

func TestRecordGrantQueuedJobRevocation(t *testing.T) {
	f := newDelegatedFixture(t)
	ctx := t.Context()
	input := map[string]any{"operation": "create", "domain_ids": []string{f.domain.ID}, "records": []dns.Record{{Name: "notdev", Type: "A", Value: "192.0.2.8", TTL: 60, Enabled: true}}}
	f.call(t, "POST", "/api/v1/record-batches", input, 403)
	input["records"] = []dns.Record{{Name: "new.dev", Type: "A", Value: "192.0.2.8", TTL: 60, Enabled: true}}
	submitted := f.call(t, "POST", "/api/v1/record-batches", input, 202)
	var body struct{ Job store.Job }
	if json.Unmarshal(submitted.Body.Bytes(), &body) != nil || body.Job.ID == "" {
		t.Fatal(submitted.Body.String())
	}
	path := "/api/v1/jobs/" + body.Job.ID
	if _, err := f.a.Store.DB.Exec("UPDATE jobs SET next_run_at=? WHERE id=?", time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), body.Job.ID); err != nil {
		t.Fatal(err)
	}
	j, err := f.a.Store.ClaimJob(ctx, "record-grants", time.Minute)
	if err != nil || j.ID != body.Job.ID {
		t.Fatal(err, j.ID)
	}
	ok, err := f.a.Store.CanRecordBatch(ctx, store.Principal{User: f.restricted}, j, f.domain.ID, "dns:read")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	f.call(t, "GET", path, nil, 200)
	f.call(t, "GET", path+"/logs", nil, 200)
	f.save(t, []store.RecordGrantRule{}, false)
	f.call(t, "GET", path, nil, 403)
	f.call(t, "GET", path+"/logs", nil, 403)
	runner := automation.Runner{Store: f.a.Store, DNSFactory: f.a.DNSFactory}
	if _, err = runner.Handlers()["record_batch"](context.Background(), j); err == nil || f.provider.writes != 0 {
		t.Fatal("queued write after revocation", err)
	}
}

type revokingDNS struct {
	*changeNameFixture
	onSecond func()
}

func (source *revokingDNS) GetRecord(ctx context.Context, id string) (dns.Record, error) {
	r, err := source.changeNameFixture.GetRecord(ctx, id)
	if id == "child" && source.onSecond != nil {
		source.onSecond()
		source.onSecond = nil
	}
	return r, err
}

type grantEventStream struct {
	*httptest.ResponseRecorder
	afterProgress func()
}

func (w *grantEventStream) Flush() {
	w.ResponseRecorder.Flush()
	if w.afterProgress != nil {
		w.afterProgress()
		w.afterProgress = nil
	}
}

func TestRecordGrantRunningWorkerAndStreamRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	f := newDelegatedFixture(t)
	s := f.a.Store
	rows := []dns.Record{f.providerView.records[1], f.providerView.records[3]}
	for i := range rows {
		rows[i].Value = "192.0.2.21"
		rows[i].Metadata = nil
	}
	submitted := f.call(t, "POST", "/api/v1/record-batches", map[string]any{"domain_ids": []string{f.domain.ID}, "operation": "update", "records": rows}, 202)
	var body struct{ Job store.Job }
	if err := json.Unmarshal(submitted.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	id := body.Job.ID
	if _, err := s.DB.Exec("UPDATE jobs SET next_run_at=? WHERE id=?", time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), id); err != nil {
		t.Fatal(err)
	}
	j, err := s.ClaimJob(ctx, "delegated", time.Minute)
	if err != nil || j.ID != id {
		t.Fatal(err, j.ID)
	}
	source := &revokingDNS{changeNameFixture: f.providerView, onSecond: func() {
		if f.provider.writes != 1 {
			t.Fatal("revocation should follow first write", f.provider.writes)
		}
		f.save(t, []store.RecordGrantRule{}, false)
	}}
	runner := automation.Runner{Store: s, DNSFactory: func(string, map[string]string, string, string) (dns.Provider, error) { return source, nil }}
	stream := &grantEventStream{ResponseRecorder: httptest.NewRecorder(), afterProgress: func() {
		if _, e := runner.Handlers()["record_batch"](ctx, j); e == nil || f.provider.writes != 1 || source.onSecond != nil {
			t.Fatalf("expected one accepted write and one denied write, got %d, %v", f.provider.writes, e)
		}
		if e := s.AddJobEvent(ctx, j, "info", "after-revocation", nil); e != nil {
			t.Fatal(e)
		}
	}}
	path := "/api/v1/jobs/" + id
	request := httptest.NewRequestWithContext(ctx, "GET", path+"/events", nil)
	request.Header.Set("Cookie", "dnsmgr_session="+f.token)
	f.a.Router.ServeHTTP(stream, request)
	if ctx.Err() != nil || stream.Code != 200 || !strings.Contains(stream.Body.String(), "event: progress") || strings.Contains(stream.Body.String(), "after-revocation") || stream.afterProgress != nil {
		t.Fatal("stream did not stop on revocation", ctx.Err(), stream.Code, stream.Body.String())
	}
	f.call(t, "GET", path+"/events", nil, 403)
	f.call(t, "GET", path+"/logs", nil, 403)
	f.call(t, "POST", path+"/retry", nil, 403)
	f.call(t, "POST", path+"/reconcile", nil, 403)
	visible := f.call(t, "GET", "/api/v1/jobs", nil, 200)
	if strings.Contains(visible.Body.String(), id) {
		t.Fatal("revoked job still visible")
	}
	audit := requestAPI(f.a, "GET", path, f.adminToken, "", nil)
	if audit.Code != 200 || !strings.Contains(audit.Body.String(), "succeeded") {
		t.Fatal("administrator cannot review accepted write", audit.Code, audit.Body.String())
	}
}
