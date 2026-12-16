package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/xuri/excelize/v2"
	"golang.org/x/crypto/bcrypt"
	"testing"
	"time"
)

type domainCreatorFixture struct {
	legacyDNSFixture
	calls int
}

func (p *domainCreatorFixture) CreateDomain(_ context.Context, name string) (dns.Domain, error) {
	p.calls++
	return dns.Domain{ID: "new-zone", Name: name}, nil
}

func TestManagementCreateDomainBatchAndPagination(t *testing.T) {
	a := testAPI(t)
	_, cookie, csrf := testUser(t, a, "admin")
	ctx := context.Background()
	account, err := a.Store.SaveAccount(ctx, store.Account{Name: "fixture", Provider: "cloudflare", Config: map[string]string{"api_token": "offline"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	provider := &domainCreatorFixture{}
	a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return provider, nil }
	w := requestAPI(a, "POST", "/api/v1/domains", cookie, csrf, map[string]any{"account_id": account.ID, "name": "create.example.invalid", "create": true})
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var domain store.Domain
	json.Unmarshal(w.Body.Bytes(), &domain)
	w = requestAPI(a, "POST", "/api/v1/domains", cookie, csrf, map[string]any{"account_id": account.ID, "name": "create.example.invalid", "create": true})
	if w.Code != 409 || provider.calls != 1 {
		t.Fatal("duplicate remote creation", w.Code, provider.calls)
	}
	w = requestAPI(a, "POST", "/api/v1/domain-batches", cookie, csrf, map[string]any{"operation": "remark", "ids": []string{"missing", domain.ID}, "data": map[string]any{"remark": "batch saved"}})
	var batch struct{ Failed, Succeeded int }
	json.Unmarshal(w.Body.Bytes(), &batch)
	if w.Code != 200 || batch.Failed != 1 || batch.Succeeded != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	for i := 0; i < 3; i++ {
		if _, err = a.Store.AddDomain(ctx, store.Domain{AccountID: account.ID, ProviderDomainID: fmt.Sprint(i), Name: fmt.Sprintf("%d.example.invalid", i), ASCIIName: fmt.Sprintf("%d.example.invalid", i), Category: "fixture"}); err != nil {
			t.Fatal(err)
		}
	}
	w = requestAPI(a, "GET", "/api/v1/domains?category=fixture&account_id="+account.ID+"&page=2&page_size=2", cookie, "", nil)
	var list struct {
		Items      []store.Domain
		Pagination struct{ Total int }
	}
	json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != 200 || len(list.Items) != 1 || list.Pagination.Total != 3 {
		t.Fatal(w.Code, w.Body.String())
	}
	_, rc, rs := testUser(t, a, "restricted")
	if w = requestAPI(a, "POST", "/api/v1/domain-batches", rc, rs, map[string]any{"operation": "delete", "ids": []string{domain.ID}}); w.Code != 403 {
		t.Fatal("batch authority", w.Code)
	}
}

func TestManagementObjectBatchAndFilters(t *testing.T) {
	a := testAPI(t)
	user, cookie, csrf := testUser(t, a, "admin")
	ids := []string{}
	category := "category-" + user.ID
	for i := 0; i < 3; i++ {
		o, err := a.Store.SaveObject(context.Background(), store.Object{Kind: "categories", Name: fmt.Sprintf("%s %d", category, i), OwnerID: user.ID, Active: true, Data: json.RawMessage(`{"name":"fixture"}`)}, true)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, o.ID)
	}
	w := requestAPI(a, "POST", "/api/v1/objects/categories/batch", cookie, csrf, map[string]any{"operation": "pause", "ids": append([]string{"missing"}, ids...)})
	var result struct{ Failed, Succeeded int }
	json.Unmarshal(w.Body.Bytes(), &result)
	if w.Code != 200 || result.Succeeded != 3 || result.Failed != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = requestAPI(a, "GET", "/api/v1/objects/categories?active=false&search="+category+"&page_size=1&page=3", cookie, "", nil)
	var list struct {
		Items      []store.Object
		Pagination struct{ Total int }
	}
	json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != 200 || len(list.Items) != 1 || list.Pagination.Total != 3 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestManagementPasswordResetRevokesSessionsAndTokens(t *testing.T) {
	a := testAPI(t)
	_, cookie, csrf := testUser(t, a, "admin")
	target, targetCookie, targetCSRF := testUser(t, a, "restricted")
	w := requestAPI(a, "POST", "/api/v1/tokens", targetCookie, targetCSRF, map[string]any{"name": "fixture", "days": 30, "scopes": []string{"dns:read"}})
	if w.Code != 201 {
		t.Fatal(w.Code)
	}
	replacement, _ := store.ID()
	w = requestAPI(a, "POST", "/api/v1/users/"+target.ID+"/password", cookie, csrf, map[string]any{"new_password": replacement})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	u, err := a.Store.User(context.Background(), target.ID)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(replacement)) != nil {
		t.Fatal("password not changed", err)
	}
	if w = requestAPI(a, "GET", "/api/v1/auth/me", targetCookie, "", nil); w.Code != 401 {
		t.Fatal("old session still valid", w.Code)
	}
	var count int
	a.Store.DB.QueryRow("SELECT COUNT(*) FROM api_tokens WHERE user_id=?", target.ID).Scan(&count)
	if count != 0 {
		t.Fatal("tokens retained")
	}
}

func TestManagementAuditPaginationDomainBoundaryAndHistory(t *testing.T) {
	f := newLegacyFixture(t)
	a := f.a
	_, cookie, csrf := testUser(t, a, "admin")
	ctx := context.Background()
	for i := 0; i < 205; i++ {
		if err := a.Store.Audit(ctx, f.admin.ID, "fixture.event", "record", fmt.Sprint(i), f.domain.ID, "", map[string]any{"index": i}); err != nil {
			t.Fatal(err)
		}
	}
	var lists [2]struct {
		Items      []map[string]any
		Pagination struct{ Total int }
	}
	for i := 0; i < 2; i++ {
		w := requestAPI(a, "GET", fmt.Sprintf("/api/v1/audit?search=fixture.event&domain_id=%s&page_size=5&page=%d", f.domain.ID, i+1), cookie, "", nil)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		json.Unmarshal(w.Body.Bytes(), &lists[i])
	}
	if len(lists[0].Items) != 5 || lists[0].Pagination.Total != 205 || lists[0].Items[0]["id"] == lists[1].Items[0]["id"] {
		t.Fatal("audit pagination not applied")
	}
	monitor, err := a.Store.SaveObject(ctx, store.Object{Kind: "monitors", OwnerID: f.admin.ID, Name: "monitor", DomainID: f.domain.ID, Data: json.RawMessage(`{}`)}, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Store.Audit(ctx, f.admin.ID, "monitor.switch", "monitor", monitor.ID, f.domain.ID, "", map[string]any{"switched": true}); err != nil {
		t.Fatal(err)
	}
	w := requestAPI(a, "GET", "/api/v1/objects/monitors/"+monitor.ID+"/history?outcome=failure", cookie, "", nil)
	var history struct {
		Items      []any
		Pagination struct{ Total int }
	}
	json.Unmarshal(w.Body.Bytes(), &history)
	if w.Code != 200 || history.Pagination.Total != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = requestAPI(a, "DELETE", "/api/v1/objects/monitors/"+monitor.ID+"/history", cookie, csrf, map[string]any{"before": time.Now().UTC()})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = requestAPI(a, "GET", "/api/v1/objects/monitors/"+monitor.ID+"/history", cookie, "", nil)
	json.Unmarshal(w.Body.Bytes(), &history)
	if history.Pagination.Total != 0 {
		t.Fatal("history not cleared")
	}
	var retained int
	a.Store.DB.QueryRow("SELECT COUNT(*) FROM audit_events WHERE action='monitor.switch' AND resource_id=?", monitor.ID).Scan(&retained)
	if retained != 1 {
		t.Fatal("clearing business view deleted audit evidence")
	}
}

type exportFixture struct {
	legacyDNSFixture
	records []dns.Record
}

func (p *exportFixture) ListRecords(context.Context, dns.ListOptions) (dns.RecordPage, error) {
	return dns.RecordPage{Total: len(p.records), Rows: p.records}, nil
}

func TestManagementXLSXExportIsSafeAndComplete(t *testing.T) {
	f := newLegacyFixture(t)
	a := f.a
	_, cookie, _ := testUser(t, a, "admin")
	provider := &exportFixture{}
	a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return provider, nil }
	provider.records = []dns.Record{{ID: "one", Name: "www", Type: "TXT", Value: `=HYPERLINK("https://example.invalid")`, TTL: 300, Enabled: true}}
	w := requestAPI(a, "GET", "/api/v1/domains/"+f.domain.ID+"/records-export", cookie, "", nil)
	var result struct{ Content string }
	json.Unmarshal(w.Body.Bytes(), &result)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	raw, err := base64.StdEncoding.DecodeString(result.Content)
	if err != nil {
		t.Fatal(err)
	}
	book, err := excelize.OpenReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer book.Close()
	value, err := book.GetCellValue("Sheet1", "C2")
	if err != nil || value != provider.records[0].Value {
		t.Fatal(value, err)
	}
	formula, _ := book.GetCellFormula("Sheet1", "C2")
	if formula != "" {
		t.Fatal("export treated TXT as a formula")
	}
}
