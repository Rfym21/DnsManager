package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

func topologyFixture(t *testing.T, a *API, name string, records ...dns.Record) store.Domain {
	t.Helper()
	ctx := t.Context()
	acc, err := a.Store.SaveAccount(ctx, store.Account{Name: "fixture", Provider: "cloudflare", Config: map[string]string{}}, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Store.DB.Exec("DELETE FROM provider_accounts WHERE id=?", acc.ID) })
	domain, err := a.Store.AddDomain(ctx, store.Domain{AccountID: acc.ID, ProviderDomainID: acc.ID, ASCIIName: name, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, query := range []string{"DELETE FROM sessions WHERE domain_id=?", "DELETE FROM domain_grants WHERE domain_id=?", "DELETE FROM zone_snapshots WHERE domain_id=?", "DELETE FROM zone_snapshot_payloads WHERE domain_id=?", "DELETE FROM domains WHERE id=?"} {
			if _, err := a.Store.DB.Exec(query, domain.ID); err != nil {
				t.Error(err)
			}
		}
	})
	if _, err = zoneplan.Save(ctx, a.Store, domain, records, "manual"); err != nil {
		t.Fatal(err)
	}
	return domain
}

func TestTopologyRedactionAndRevocation(t *testing.T) {
	a := testAPI(t)
	admin, master, _ := testUser(t, a, "admin")
	reader, cookie, _ := testUser(t, a, "restricted")
	record := dns.Record{ID: "a", Name: "@", Type: "A", Value: "192.0.2.1", Enabled: true, TTL: 300, Remark: "private-note"}
	allowed := topologyFixture(t, a, "public.test", record, dns.Record{ID: "x", Name: "_secret", Type: "TXT", Value: "sensitive-value", TTL: 300})
	hidden := topologyFixture(t, a, "private.test", record)
	if _, err := a.Store.DB.Exec("INSERT INTO domain_grants(user_id,domain_id,permissions) VALUES(?,?,'[\"dns:read\"]')", reader.ID, allowed.ID); err != nil {
		t.Fatal(err)
	}
	data := json.RawMessage(`{"provider":"ssh","config":{"host":"192.0.2.1","privatekey":"unused-key-field"}}`)
	if _, err := a.Store.SaveObject(t.Context(), store.Object{Kind: "deploy_accounts", Name: "registered-server", Active: true, Data: data, OwnerID: admin.ID}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := zoneplan.Save(t.Context(), a.Store, allowed, []dns.Record{{Name: "synthetic", Type: "A", Value: "192.0.2.2", Enabled: true, TTL: 60}}, "cluster"); err != nil {
		t.Fatal(err)
	}
	read := func(token, query string) TopologyResponse {
		t.Helper()
		w := requestAPI(a, "GET", "/api/v1/topology?"+query, token, "", nil)
		var result TopologyResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		for _, secret := range []string{"sensitive-value", "unused-key-field", "private-note", "_secret", "synthetic"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatalf("unexpected %s in graph", secret)
			}
		}
		return result
	}
	got := read(cookie, "reverse=192.0.2.1")
	if len(got.Domains) != 1 || len(got.Items) != 1 || got.Items[0].Name != "public.test" || got.Items[0].Shared || len(got.Items[0].Hosts) > 0 || got.Pagination["total"] != 1 {
		t.Fatalf("hidden resources affected graph: %+v", got)
	}
	if result := read(cookie, "domain_id="+hidden.ID); len(result.Items) != 0 || result.Pagination["total"] != 0 {
		t.Fatal(result)
	}
	adminGraph := read(master, "ip=192.0.2.1")
	if len(adminGraph.Items) != 2 || !adminGraph.Items[0].Shared || len(adminGraph.Items[0].Hosts) != 1 || adminGraph.Items[0].Hosts[0] != "registered-server" {
		t.Fatal(adminGraph)
	}
	if _, err := a.Store.DB.Exec("UPDATE domains SET hidden=TRUE WHERE id=?", hidden.ID); err != nil {
		t.Fatal(err)
	}
	if graph := read(master, "reverse=192.0.2.1"); len(graph.Items) != 1 || graph.Items[0].Shared || graph.Pagination["total"] != 1 {
		t.Fatal("hidden domain affected admin graph", graph)
	}
	if _, err := a.Store.DB.Exec("DELETE FROM domain_grants WHERE user_id=?", reader.ID); err != nil {
		t.Fatal(err)
	}
	if result := read(cookie, "reverse=192.0.2.1"); len(result.Domains) != 0 || len(result.Items) != 0 || result.Pagination["total"] != 0 {
		t.Fatal("revoked graph still accessible", result)
	}
	if _, err := a.Store.DB.Exec("UPDATE domains SET quicklogin_enabled=TRUE WHERE id=?", allowed.ID); err != nil {
		t.Fatal(err)
	}
	quick, _, err := a.Store.CreateSession(t.Context(), admin, allowed.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if w := requestAPI(a, "GET", "/api/v1/topology", quick, "", nil); w.Code != 403 {
		t.Fatal("quick login accepted", w.Code)
	}
	for _, filter := range []string{"ip=invalid", "page_size=101", "page=0", "reverse=not%20a%20name"} {
		if w := requestAPI(a, "GET", "/api/v1/topology?"+filter, master, "", nil); w.Code != 400 {
			t.Fatal(filter, w.Code)
		}
	}
}

func TestTopologyCyclesProxyAndReverse(t *testing.T) {
	snapshot := zoneplan.Snapshot{DomainID: "one", AccountID: "a", Zone: "example.test", Source: "manual", Records: []dns.Record{
		{Name: "one", Type: "CNAME", Value: "TWO.EXAMPLE.TEST.", Enabled: true},
		{Name: "two", Type: "CNAME", Value: "one.example.test.", Enabled: true},
		{Name: "*", Type: "CNAME", Value: "one.example.test", Enabled: true},
		{Name: "www", Type: "CNAME", Value: "mail.example.test.", Enabled: true},
		{Name: "mail", Type: "AAAA", Values: []string{"2001:db8:0::1", "2001:db8::2"}, Enabled: true},
		{Name: "proxy", Type: "A", Value: "192.0.2.2", Proxied: true, Enabled: true},
		{Name: "paused", Type: "A", Value: "192.0.2.2", Enabled: false},
	}}
	rows := topologyEdges(snapshot, map[string][]string{"192.0.2.2": {"private"}})
	other := snapshot
	other.AccountID = "b"
	other.DomainID = "two"
	other.Records = []dns.Record{{Name: "alias", Type: "CNAME", Value: "mail.example.test", Enabled: true}}
	rows = append(rows, topologyEdges(other, nil)...)
	annotateTopology(rows)
	if len(rows) != 9 || !rows[0].Cycle || !rows[1].Cycle || rows[2].Cycle || !rows[2].Wildcard || rows[4].Target != "2001:db8::1" || !rows[6].Proxied || len(rows[6].Hosts) > 0 || rows[6].Shared {
		t.Fatal(rows)
	}
	if hit := topologyReferences(rows, "one.example.test"); len(hit) != 3 {
		t.Fatal("cyclic reverse lookup", hit)
	}
	if hit := topologyReferences(rows, "2001:db8::1"); len(hit) != 2 || !hit[3] || !hit[4] {
		t.Fatal("alias chain leaked between accounts", hit)
	}
}

func TestTopologyPagination(t *testing.T) {
	a := testAPI(t)
	_, cookie, _ := testUser(t, a, "admin")
	rows := make([]dns.Record, 1001)
	for i := range rows {
		rows[i] = dns.Record{ID: fmt.Sprint(i), Name: fmt.Sprintf("host%04d", i), Type: "A", Value: "192.0.2.8", TTL: 300, Enabled: true}
	}
	d := topologyFixture(t, a, "page.test", rows...)
	w := requestAPI(a, "GET", "/api/v1/topology?account_id="+d.AccountID+"&page_size=100&page=11", cookie, "", nil)
	var result TopologyResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Pagination["total"] != 1001 || len(result.Items) != 1 || result.Items[0].Name != "host1000.page.test" {
		t.Fatal(w.Code, w.Body.String())
	}
	r := httptest.NewRequest("GET", "/api/v1/topology", nil)
	if q, ok := parseTopologyFilter(r); !ok || q.size != 20 {
		t.Fatal(q)
	}
}

func TestTopologyScopesAndSubdomainGrant(t *testing.T) {
	a := testAPI(t)
	admin, cookie, csrf := testUser(t, a, "admin")
	reader, limited, _ := testUser(t, a, "restricted")
	record := dns.Record{ID: "row", Name: "foo", Type: "A", Value: "192.0.2.42", TTL: 300, Enabled: true}
	domain := topologyFixture(t, a, "restricted.test", record)
	// A failed empty capture must not replace the previous complete page.
	if latest, err := zoneplan.Save(t.Context(), a.Store, domain, nil, "scheduled"); err == nil || latest.Status != "incomplete" {
		t.Fatal("empty capture was accepted", err)
	}
	if _, err := a.Store.SaveObject(t.Context(), store.Object{Kind: "deploy_accounts", Name: "restricted-server", Active: true, OwnerID: admin.ID, Data: json.RawMessage(`{"provider":"ftp","config":{"host":"192.0.2.42"}}`)}, true); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/topology?domain_id=" + domain.ID
	for _, test := range []struct {
		scopes []string
		code   int
		host   bool
	}{
		{[]string{"admin"}, 403, false},
		{[]string{"dns:write"}, 403, false},
		{[]string{"dns:read"}, 200, false},
		{[]string{"dns:read", "admin"}, 200, true},
	} {
		issued := requestAPI(a, "POST", "/api/v1/tokens", cookie, csrf, map[string]any{"name": "topology", "days": 1, "scopes": test.scopes})
		var token struct {
			Token string `json:"token"`
		}
		if issued.Code != 201 || json.Unmarshal(issued.Body.Bytes(), &token) != nil || token.Token == "" {
			t.Fatal("issue scoped token", issued.Code)
		}
		request := httptest.NewRequest("GET", path, nil)
		request.Header.Set("Authorization", "Bearer "+token.Token)
		w := httptest.NewRecorder()
		a.Router.ServeHTTP(w, request)
		if w.Code != test.code || strings.Contains(w.Body.String(), "restricted-server") != test.host || strings.Contains(w.Body.String(), "foo.restricted.test") != (test.code == 200) {
			t.Fatalf("unexpected response for %v: %d %s", test.scopes, w.Code, w.Body.String())
		}
	}
	state, err := a.Store.RecordGrants(t.Context(), reader.ID, domain.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Store.ReplaceRecordGrants(t.Context(), store.Principal{User: admin}, reader.ID, domain.ID, state.Revision, []store.RecordGrantRule{{Name: "foo", Actions: []string{"read"}, Types: []string{"A"}}}, false, "topology-test")
	if err != nil {
		t.Fatal(err)
	}
	w := requestAPI(a, "GET", path, limited, "", nil)
	var result TopologyResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Domains) > 0 || len(result.Items) > 0 || result.Pagination["total"] != 0 {
		t.Fatalf("delegated identity saw graph: %d %s", w.Code, w.Body.String())
	}
}

func TestTopologyRegisteredOwnerAndProxyLines(t *testing.T) {
	for _, provider := range []string{"cloudflare", "aliyunesa", "dnspod"} {
		snapshot := zoneplan.Snapshot{Zone: "example.test", Provider: provider, Records: []dns.Record{
			{Name: "n", Type: "A", Value: "192.0.2.7", Enabled: true, Line: "1"},
			{Name: "_service", Type: "CNAME", Value: "_external.example.test.", Enabled: true},
			{Name: "self", Type: "CNAME", Value: "self.example.test.", Enabled: true},
		}}
		rows := topologyEdges(snapshot, map[string][]string{"n.example.test": {"configured-owner"}, "_external.example.test": {"configured-target"}})
		annotateTopology(rows)
		if len(rows) != 3 || len(rows[1].Hosts) != 1 || rows[1].Hosts[0] != "configured-target" || !rows[2].Cycle {
			t.Fatal(provider, rows)
		}
		if provider == "dnspod" {
			if len(rows[0].Hosts) != 1 || rows[0].Proxied {
				t.Fatal("non-proxy regional line", rows[0])
			}
		} else if len(rows[0].Hosts) > 0 || !rows[0].Proxied {
			t.Fatal("proxy line exposed host association", rows[0])
		}
	}
}
