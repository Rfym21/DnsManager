package httpapi

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/backup"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestAuditExportImport(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	f := newLegacyFixture(t)
	a := f.a
	_, cookie, _ := testUser(t, a, "admin")
	p := &exportFixture{records: []dns.Record{{ID: "one", Name: "www", Type: "A", Value: "192.0.2.1", Values: []string{"192.0.2.1", "192.0.2.2"}, TTL: 600, Line: "default", Enabled: true}, {ID: "two", Name: "staging", Type: "A", Value: "192.0.2.3", TTL: 600, Line: "default", Enabled: false}}}
	a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return p, nil }
	w := requestAPI(a, "GET", "/api/v1/domains/"+f.domain.ID+"/records-export", cookie, "", nil)
	var r struct{ Content string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil {
		t.Fatal(w.Code)
	}
	raw, e := base64.StdEncoding.DecodeString(r.Content)
	if e != nil {
		t.Fatal(e)
	}
	rows, _, e := readImportWorkbook(context.Background(), raw, ".xlsx")
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("xlsx rows %v", rows)
	if !strings.Contains(fmt.Sprint(rows), "192.0.2.2") {
		t.Error("second RRset value lost")
	}
	lines, _ := p.Lines(context.Background())
	preview, e := normalizeImportRows(rows, lines, 1, f.domain.ASCIIName, p.Descriptor().Capabilities)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range preview.Items {
		if v.Name == "staging" {
			t.Logf("disabled row preview enabled=%v valid=%v warnings=%v", v.Enabled, v.Valid, preview.Warnings)
			if v.Valid && v.Enabled {
				t.Error("disabled row re-enabled")
			}
			return
		}
	}
	t.Fatal("row missing")
}
func TestAuditCancelBackup(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	a := testAPI(t)
	u, token, csrf := testUser(t, a, "admin")
	s := a.Store
	ctx := context.Background()
	j, e := s.CreateJob(ctx, store.Job{Kind: "schedules", OwnerID: u.ID, Payload: []byte("{}")})
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.ClaimJob(ctx, "audit", time.Minute)
	if e != nil || c.ID != j.ID {
		t.Fatal(e)
	}
	w := requestAPI(a, "POST", "/api/v1/jobs/"+j.ID+"/cancel", token, csrf, map[string]any{})
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if _, e = s.DB.Exec("UPDATE jobs SET lease_until=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 SECOND) WHERE id=?", j.ID); e != nil {
		t.Fatal(e)
	}
	_, claim := s.ClaimJob(ctx, "new", time.Minute)
	_, _, capture := backup.Capture(ctx, s, true)
	t.Log("reclaim", claim, "backup", capture)
	if !errors.Is(claim, sql.ErrNoRows) || capture != nil {
		t.Error("backup blocked after cancelled lease expired")
	}
}
func TestAuditMCPHost(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	f := newLegacyFixture(t)
	call := mcpProtocolClient(t, f.a)
	created := requireMCPResult(t, call("schedule_manage", map[string]any{"action": "add", "did": f.domain.ID, "rr": "www", "recordid": "r1", "recordinfo": map[string]any{"Type": "A", "Name": "www", "Value": "192.0.2.1", "TTL": 600, "Status": "1", "Line": "default"}, "type": 1, "cycle": 1, "switchdate": "3", "switchtime": "21:30", "switchtype": 0, "value": "192.0.2.2", "line": ""}), false)
	id := created["id"].(string)
	for kw, want := range map[string]int{f.domain.Name: 1, "www": 1, "WWW": 1, "192.0.2.2": 0} {
		res := requireMCPResult(t, call("schedule_query", map[string]any{"action": "list", "type": 1, "kw": kw, "pagesize": 1}), false)
		items := res["items"].([]any)
		if len(items) != want || res["pagination"].(map[string]any)["total"] != float64(want) || want == 1 && items[0].(map[string]any)["id"] != id {
			t.Errorf("unexpected host results for %q: %v", kw, res)
		}
	}
}

func TestAuditMCPCategory(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	f := newLegacyFixture(t)
	call := mcpProtocolClient(t, f.a)
	ctx := context.Background()
	o, e := f.a.Store.SaveObject(ctx, store.Object{Kind: "categories", Name: "Sample", OwnerID: f.admin.ID, Data: []byte("{}"), Active: true}, true)
	if e != nil {
		t.Fatal(e)
	}
	checkCategory := func(want string) {
		t.Helper()
		d, e := f.a.Store.Domain(ctx, f.domain.ID)
		if e != nil {
			t.Fatal(e)
		}
		if d.Category != want {
			t.Errorf("stored category = %q, want %q", d.Category, want)
		}
	}
	requireMCPResult(t, call("domain_manage", map[string]any{"action": "edit", "id": f.domain.ID, "cid": o.ID}), false)
	checkCategory("Sample")
	requireMCPResult(t, call("domain_manage", map[string]any{"action": "edit", "id": f.domain.ID, "cid": "0"}), false)
	checkCategory("")
	o.Data = []byte(`{"name":"Displayed"}`)
	if _, e = f.a.Store.SaveObject(ctx, o, false); e != nil {
		t.Fatal(e)
	}
	requireMCPResult(t, call("domain_manage", map[string]any{"action": "set_category", "ids": []string{f.domain.ID}, "cid": o.ID}), false)
	checkCategory("Displayed")
	for cid, want := range map[string]int{o.ID: 1, "0": 0} {
		res := requireMCPResult(t, call("domain_query", map[string]any{"action": "list", "query": map[string]any{"cid": cid}}), false)
		if res["pagination"].(map[string]any)["total"] != float64(want) {
			t.Errorf("unexpected category filter result: %v", res)
		}
	}
	if resp := call("domain_manage", map[string]any{"action": "edit", "id": f.domain.ID, "cid": f.certID}); resp.Error == nil {
		t.Fatal("non-category ID accepted")
	}
	checkCategory("Displayed")
	requireMCPResult(t, call("domain_manage", map[string]any{"action": "edit", "id": f.domain.ID, "category": "Native", "cid": o.ID}), false)
	checkCategory("Native")
	requireMCPResult(t, call("domain_manage", map[string]any{"action": "set_category", "ids": []string{f.domain.ID}, "cid": 0}), false)
	checkCategory("")
	for cid, want := range map[string]int{o.ID: 0, "0": 1} {
		res := requireMCPResult(t, call("domain_query", map[string]any{"action": "list", "cid": cid, "query": map[string]any{"page_size": 1}}), false)
		if res["pagination"].(map[string]any)["total"] != float64(want) {
			t.Errorf("unexpected category filter result after clearing: %v", res)
		}
	}
}

type auditPagedDNS struct {
	legacyDNSFixture
	calls int
}

func (p *auditPagedDNS) ListRecords(_ context.Context, o dns.ListOptions) (dns.RecordPage, error) {
	p.calls++
	rows := []dns.Record{}
	for n := (o.Page - 1) * o.PageSize; n < min(1001, o.Page*o.PageSize); n++ {
		rows = append(rows, dns.Record{ID: fmt.Sprint(n), Name: fmt.Sprintf("www%d", n), Type: "A", TTL: 300, Value: "192.0.2.1", Enabled: true})
	}
	return dns.RecordPage{Rows: rows, Total: 1001}, nil
}

func TestAuditLegacyPage(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	f := newLegacyFixture(t)
	p := &auditPagedDNS{}
	f.a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return p, nil }
	p.clientPage = true
	w := legacyRequest(f.a, "/api/record/data/21", "1", url.Values{"limit": {"10"}, "offset": {"5"}})
	var items []map[string]any
	if json.Unmarshal(w.Body.Bytes(), &items) != nil {
		t.Fatal(w.Code)
	}
	if len(items) != 1001 || p.calls != 2 {
		t.Error("legacy client pagination truncated")
	}
	for i, item := range items {
		if item["RecordId"] != fmt.Sprint(i) {
			t.Fatalf("unexpected client record at index %d: %v", i, item)
		}
	}
	p.clientPage = false
	for _, tc := range []struct{ offset, limit, count, calls int }{
		{5, 10, 10, 2}, {10, 10, 10, 1}, {998, 10, 3, 2}, {1000, 10, 1, 1},
		{1001, 10, 0, 1}, {1020, 10, 0, 1}, {0, 5000, 1000, 1}, {1, 5000, 1000, 2},
	} {
		p.calls = 0
		w = legacyRequest(f.a, "/api/record/data/21", "1", url.Values{"limit": {fmt.Sprint(tc.limit)}, "offset": {fmt.Sprint(tc.offset)}})
		var response struct {
			Total int
			Rows  []map[string]any
		}
		if json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Total != 1001 || len(response.Rows) != tc.count || p.calls != tc.calls {
			t.Fatalf("server page %+v: total=%d rows=%d calls=%d", tc, response.Total, len(response.Rows), p.calls)
		}
		for i, row := range response.Rows {
			if row["RecordId"] != fmt.Sprint(tc.offset+i) {
				t.Fatalf("unexpected record at offset %d, index %d: %v", tc.offset, i, row)
			}
		}
	}
}
