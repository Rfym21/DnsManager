package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

type mcpProtocolResponse struct {
	Result *struct {
		IsError           bool
		StructuredContent map[string]any
	}
	Error *struct {
		Code    int
		Message string
	}
}

func mcpProtocolClient(t *testing.T, a *API) func(string, map[string]any) mcpProtocolResponse {
	t.Helper()
	_, session, csrf := testUser(t, a, "admin")
	issued := requestAPI(a, "POST", "/api/v1/tokens", session, csrf, map[string]any{"name": "protocol", "scopes": []string{"admin", "dns:read", "dns:write"}, "days": 1})
	var credential struct{ Token string }
	if issued.Code != 201 || json.Unmarshal(issued.Body.Bytes(), &credential) != nil || credential.Token == "" {
		t.Fatal("could not issue protocol test credential", issued.Code)
	}
	return func(tool string, args map[string]any) mcpProtocolResponse {
		t.Helper()
		input, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/mcp", bytes.NewReader(input))
		req.Header.Set("Authorization", "Bearer "+credential.Token)
		out := httptest.NewRecorder()
		a.Router.ServeHTTP(out, req)
		var response mcpProtocolResponse
		if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &response) != nil || (response.Result == nil && response.Error == nil) {
			t.Fatalf("invalid MCP response: %d %s", out.Code, out.Body.String())
		}
		return response
	}
}

func requireMCPResult(t *testing.T, response mcpProtocolResponse, failed bool) map[string]any {
	t.Helper()
	if response.Error != nil {
		t.Fatalf("RPC error: %d %s", response.Error.Code, response.Error.Message)
	}
	if response.Result == nil || response.Result.IsError != failed {
		t.Fatalf("unexpected tool result: %+v", response.Result)
	}
	return response.Result.StructuredContent
}

type mcpWeightFixture struct {
	*legacyDNSFixture
	calls      []string
	failRecord string
	failGroup  bool
	options    dns.ListOptions
}

func (p *mcpWeightFixture) ListRecords(context.Context, dns.ListOptions) (dns.RecordPage, error) {
	rows := []dns.Record{
		{ID: "a", Name: "www", Type: "A", Line: "default", Value: "192.0.2.10"},
		{ID: "b", Name: "www", Type: "A", Line: "default", Value: "192.0.2.11"},
		{ID: "alias", Name: "www", Type: "CNAME", Line: "default", Value: "target.test"},
	}
	return dns.RecordPage{Rows: rows, Total: len(rows)}, nil
}
func (p *mcpWeightFixture) WeightGroups(_ context.Context, options dns.ListOptions) ([]dns.WeightGroup, int, error) {
	p.options = options
	return []dns.WeightGroup{{Name: "www", Type: "A", Line: "default"}}, 1, nil
}
func (p *mcpWeightFixture) SetWeightGroup(_ context.Context, name, typ, line string, enabled bool) error {
	p.calls = append(p.calls, fmt.Sprintf("group:%s:%s:%s:%t", name, typ, line, enabled))
	if p.failGroup {
		return errors.New("group denied")
	}
	return nil
}
func (p *mcpWeightFixture) SetWeight(_ context.Context, id string, weight int) error {
	p.calls = append(p.calls, fmt.Sprintf("record:%s:%d", id, weight))
	if id == p.failRecord {
		return errors.New("record denied")
	}
	return nil
}

func TestMCPWeightsValidationAndPartialFailure(t *testing.T) {
	f := newLegacyFixture(t)
	p := &mcpWeightFixture{legacyDNSFixture: f.provider}
	f.a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return p, nil }
	call := mcpProtocolClient(t, f.a)
	weights := func(typ string, status any, rows any) mcpProtocolResponse {
		p.calls = nil
		return call("record_manage", map[string]any{"action": "weight_update", "domain_id": f.domain.ID, "subdomain": "www", "type": typ, "line": "default", "status": status, "weights": rows})
	}
	for _, invalid := range []any{map[string]any{"a": 10, "z": 101}, map[string]any{"a": 10, "z": -1}, map[string]any{"a": 10, "z": 1.5}, map[string]any{"": 10}, map[string]any{}, []int{1, 2}} {
		response := weights("A", "1", invalid)
		if response.Error == nil || response.Error.Code != -32602 || len(p.calls) != 0 {
			t.Fatalf("invalid weights mutated provider: %+v %v", response, p.calls)
		}
	}
	requireMCPResult(t, weights("A", "1", map[string]any{"b": 80, "a": 20}), false)
	if !reflect.DeepEqual(p.calls, []string{"group:www:A:default:true", "record:a:20", "record:b:80"}) {
		t.Fatal(p.calls)
	}
	requireMCPResult(t, weights("CNAME", "1", map[string]any{"a": 0, "b": 100}), false)
	if !reflect.DeepEqual(p.calls, []string{"record:a:0", "record:b:100"}) {
		t.Fatal(p.calls)
	}
	requireMCPResult(t, weights("CNAME", "0", nil), false)
	if !reflect.DeepEqual(p.calls, []string{"group:www:CNAME:default:false"}) {
		t.Fatal(p.calls)
	}
	p.failRecord = "a"
	partial := requireMCPResult(t, weights("A", "1", map[string]any{"a": 25, "b": 75}), true)
	if len(partial["items"].([]any)) != 2 || !reflect.DeepEqual(p.calls, []string{"group:www:A:default:true", "record:a:25", "record:b:75"}) {
		t.Fatal(partial, p.calls)
	}
	p.failGroup = true
	requireMCPResult(t, weights("A", "1", map[string]any{"a": 50}), true)
	if len(p.calls) != 1 {
		t.Fatal("weights written after group failure", p.calls)
	}
	p.failGroup, p.failRecord, p.calls = false, "", nil
	requireMCPResult(t, call("record_manage", map[string]any{"action": "weight_update", "domain_id": f.domain.ID, "body": map[string]any{"record_id": "single", "weight": 40}}), false)
	if !reflect.DeepEqual(p.calls, []string{"record:single:40"}) {
		t.Fatal("native single-record write failed", p.calls)
	}
	requireMCPResult(t, call("record_query", map[string]any{"action": "weight_list", "domain_id": f.domain.ID, "query": map[string]any{"kw": "www", "pagesize": 12, "page": 2}}), false)
	if p.options.Keyword != "www" || p.options.PageSize != 12 || p.options.Page != 2 {
		t.Fatal("query aliases lost", p.options)
	}
}

func TestMCPCloudflareIngressPathAndDNSOwnership(t *testing.T) {
	a := testAPI(t)
	call := mcpProtocolClient(t, a)
	var mu sync.Mutex
	current := map[string]any{
		"ingress": []any{
			map[string]any{"hostname": "app.example.com", "path": "/a", "service": "http://localhost:8000", "originRequest": map[string]any{"noTLSVerify": true}},
			map[string]any{"hostname": "app.example.com", "path": "/b", "service": "http://localhost:8001"},
			map[string]any{"hostname": "keep.example.com", "service": "http://localhost:8002"},
			map[string]any{"service": "http_status:403"},
		},
		"warp-routing":  map[string]any{"enabled": true},
		"originRequest": map[string]any{"connectTimeout": 30},
	}
	records := map[string]map[string]any{"external": {"id": "external", "type": "CNAME", "name": "keep.example.com", "content": "tunnel.cfargotunnel.com", "proxied": true}}
	configWrites, creates, deletes := 0, 0, 0
	conflictAfterRead := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var body map[string]any
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		var result any
		switch {
		case strings.HasSuffix(r.URL.Path, "/configurations"):
			if r.Method == "PUT" {
				configWrites++
				current = body["config"].(map[string]any)
			}
			result = map[string]any{"config": current}
		case strings.HasSuffix(r.URL.Path, "/dns_records") && r.Method == "GET":
			rows := []any{}
			for _, record := range records {
				if record["name"] == r.URL.Query().Get("name") {
					rows = append(rows, record)
				}
			}
			result = rows
		case strings.HasSuffix(r.URL.Path, "/dns_records") && r.Method == "POST":
			creates++
			id := fmt.Sprintf("owned-%d", creates)
			body["id"] = id
			records[id] = body
			result = body
		case strings.Contains(r.URL.Path, "/dns_records/") && r.Method == "DELETE":
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			if id == "external" {
				t.Error("deleted an unowned DNS record")
			}
			deletes++
			delete(records, id)
			result = map[string]any{"id": id}
		default:
			t.Errorf("unexpected CF call: %s %s", r.Method, r.URL)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
		if conflictAfterRead && r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/configurations") {
			conflictAfterRead = false
			current["originRequest"] = map[string]any{"connectTimeout": 45}
		}
	}))
	defer server.Close()
	account, err := a.Store.SaveAccount(t.Context(), store.Account{Name: "CF protocol", Provider: "cloudflare", Config: map[string]string{"api_url": server.URL, "api_token": "fixture", "account_id": "cf-account"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := a.Store.AddDomain(t.Context(), store.Domain{AccountID: account.ID, Name: "example.com", ASCIIName: "example.com", ProviderDomainID: "zone"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Store.DB.Exec("DELETE FROM settings WHERE name=?", "cf-tunnel:"+account.ID+":tunnel")
		a.Store.DB.Exec("DELETE FROM domains WHERE id=?", domain.ID)
		a.Store.DB.Exec("DELETE FROM provider_accounts WHERE id=?", account.ID)
	})
	change := func(action, hostname, path string) mcpProtocolResponse {
		return call("cf_tunnel_manage", map[string]any{"action": action, "account_id": account.ID, "tunnel_id": "tunnel", "hostname": hostname, "path": path, "service": "http://localhost:9000"})
	}
	data := requireMCPResult(t, change("public_hostname_save", "APP.example.com.", "/a"), false)
	config := data["config"].(map[string]any)
	rows := config["ingress"].([]any)
	if len(rows) != 4 || rows[0].(map[string]any)["service"] != "http://localhost:9000" || rows[1].(map[string]any)["service"] != "http://localhost:8001" || rows[0].(map[string]any)["originRequest"].(map[string]any)["noTLSVerify"] != true || rows[3].(map[string]any)["service"] != "http_status:403" || config["warp-routing"].(map[string]any)["enabled"] != true || config["originRequest"].(map[string]any)["connectTimeout"] != float64(30) {
		t.Fatalf("single-path change lost configuration: %v", config)
	}
	requireMCPResult(t, change("public_hostname_delete", "app.example.com", "/a"), false)
	mu.Lock()
	if creates != 1 || deletes != 0 || len(records) != 2 {
		t.Errorf("DNS not retained for second path: creates=%d deletes=%d records=%v", creates, deletes, records)
	}
	mu.Unlock()
	requireMCPResult(t, change("public_hostname_delete", "app.example.com", "/b"), false)
	requireMCPResult(t, change("public_hostname_delete", "keep.example.com", ""), false)
	mu.Lock()
	if deletes != 1 || len(records) != 1 || records["external"] == nil {
		t.Errorf("owned DNS cleanup: deletes=%d records=%v", deletes, records)
	}
	writesBefore := configWrites
	conflictAfterRead = true
	mu.Unlock()
	requireMCPResult(t, change("public_hostname_save", "new.example.com", ""), true)
	mu.Lock()
	if configWrites != writesBefore || current["originRequest"].(map[string]any)["connectTimeout"] != 45 {
		t.Error("concurrent tunnel configuration overwritten")
	}
	mu.Unlock()
	missing := change("public_hostname_delete", "missing.example.com", "")
	if missing.Error == nil || missing.Error.Code != -32602 {
		t.Fatal("missing rule deletion was accepted")
	}
	stale := call("cf_tunnel_manage", map[string]any{"action": "public_hostname_save", "account_id": account.ID, "tunnel_id": "tunnel", "hostname": "new.example.com", "service": "http://localhost:9000", "version": "stale"})
	if stale.Error == nil || stale.Error.Code != -32602 {
		t.Fatal("stale version accepted")
	}
	mu.Lock()
	current["ingress"] = []any{}
	mu.Unlock()
	added := requireMCPResult(t, change("public_hostname_save", "new.example.com", ""), false)
	rules := added["config"].(map[string]any)["ingress"].([]any)
	if len(rules) != 2 || rules[1].(map[string]any)["service"] != "http_status:404" {
		t.Fatal("fallback was not added", rules)
	}
}

func TestMCPCloudflareHostnameBatchArguments(t *testing.T) {
	a := testAPI(t)
	call := mcpProtocolClient(t, a)
	var mu sync.Mutex
	writes := []map[string]any{}
	deleted := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if id == "bad" {
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 1, "message": "fixture denied"}}})
			return
		}
		var result any = body
		switch r.Method {
		case "GET":
			result = map[string]any{"id": id, "ssl": map[string]any{"method": "txt", "type": "dv", "settings": map[string]any{"min_tls_version": "1.2", "http2": "on"}}}
		case "POST", "PATCH":
			writes = append(writes, body)
		case "DELETE":
			deleted = append(deleted, id)
			result = map[string]any{"id": id}
		default:
			t.Errorf("unexpected hostname method: %s", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
	}))
	defer server.Close()
	account, err := a.Store.SaveAccount(t.Context(), store.Account{Name: "CF hostname protocol", Provider: "cloudflare", Config: map[string]string{"api_url": server.URL, "api_token": "fixture", "account_id": "cf-account"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := a.Store.AddDomain(t.Context(), store.Domain{AccountID: account.ID, Name: "example.com", ASCIIName: "example.com", ProviderDomainID: "zone"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Store.DB.Exec("DELETE FROM domains WHERE id=?", domain.ID)
		a.Store.DB.Exec("DELETE FROM provider_accounts WHERE id=?", account.ID)
	})
	change := func(action string, fields map[string]any) mcpProtocolResponse {
		return call("cf_hostname_manage", map[string]any{"action": action, "domain_id": domain.ID, "body": fields})
	}
	requireMCPResult(t, change("batch_add", map[string]any{"hostnames": []string{"app.example.com"}, "ssl_method": "http", "min_tls_version": "1.3"}), false)
	requireMCPResult(t, change("batch_update", map[string]any{"hostname_ids": []string{"one", "two"}, "ssl_method": "", "min_tls_version": "1.3"}), false)
	partial := requireMCPResult(t, change("batch_delete", map[string]any{"hostname_ids": []string{"one", "bad", "two"}}), true)
	if partial["succeeded"] != float64(2) || partial["failed"] != float64(1) {
		t.Fatal(partial)
	}
	mu.Lock()
	if !reflect.DeepEqual(deleted, []string{"one", "two"}) || len(writes) != 3 {
		t.Error("batch did not continue", deleted, writes)
	}
	firstSSL := writes[0]["ssl"].(map[string]any)
	if firstSSL["method"] != "http" || firstSSL["type"] != "dv" || firstSSL["settings"].(map[string]any)["min_tls_version"] != "1.3" {
		t.Error("flat TLS settings not translated", firstSSL)
	}
	for _, body := range writes[1:] {
		ssl := body["ssl"].(map[string]any)
		settings := ssl["settings"].(map[string]any)
		if ssl["method"] != "txt" || settings["min_tls_version"] != "1.3" || settings["http2"] != "on" {
			t.Error("unmodified TLS settings lost", ssl)
		}
	}
	mu.Unlock()
	invalid := change("batch_add", map[string]any{"hostnames": []string{"app.example.com"}, "ssl_method": "bad"})
	if invalid.Error == nil || invalid.Error.Code != -32602 {
		t.Fatal("invalid TLS accepted")
	}
	mu.Lock()
	if len(writes) != 3 {
		t.Error("invalid TLS reached provider")
	}
	mu.Unlock()
}
