package httpapi

import (
	"encoding/json"
	"fmt"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPToolAccessAndDispatch(t *testing.T) {
	f := newLegacyFixture(t)
	a := f.a
	a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return f.provider, nil }
	_, session, csrf := testUser(t, a, "admin")
	issue := func(scopes ...string) string {
		response := requestAPI(a, "POST", "/api/v1/tokens", session, csrf, map[string]any{"name": "test", "scopes": scopes, "days": 1})
		var data struct{ Token string }
		if response.Code != 201 || json.Unmarshal(response.Body.Bytes(), &data) != nil || data.Token == "" {
			t.Fatal("issue token", response.Code)
		}
		return data.Token
	}
	read := issue("dns:read")
	full := issue("dns:read", "dns:write", "admin")
	call := func(token, input string, status int) string {
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(input))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		out := httptest.NewRecorder()
		a.Router.ServeHTTP(out, req)
		if out.Code != status {
			t.Fatal(out.Code, out.Body.String())
		}
		return out.Body.String()
	}
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	call("", list, 401)
	if response := requestAPI(a, "POST", "/mcp", session, csrf, nil); response.Code != 401 {
		t.Fatal("cookie authorized MCP")
	}
	if response := call(read, list, 200); strings.Contains(response, "record_manage") || !strings.Contains(response, "record_query") {
		t.Fatal(response)
	}
	var result struct {
		Result struct{ Tools []struct{ Name string } }
	}
	if json.Unmarshal([]byte(call(full, list, 200)), &result) != nil || len(result.Result.Tools) != 28 {
		t.Fatal("unexpected tools", len(result.Result.Tools))
	}
	if out := call(read, `[{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26"}},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":"x","method":"ping"}]`, 200); !strings.Contains(out, "2025-03-26") || strings.Count(out, `"jsonrpc"`) != 2 {
		t.Fatal(out)
	}
	call(read, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202)
	batch := fmt.Sprintf(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"domain_manage","arguments":{"action":"batch_remark","ids":["missing",%q],"remark":"updated"}}}`, f.domain.ID)
	out := call(full, batch, 200)
	if !strings.Contains(out, `"isError":true`) || !strings.Contains(out, `"ok":true`) {
		t.Fatal(out)
	}
	domain, err := a.Store.Domain(t.Context(), f.domain.ID)
	if err != nil || domain.Remark != "updated" || domain.Category != f.domain.Category {
		t.Fatal(domain, err)
	}
	query := fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"record_query","arguments":{"action":"list","domain_id":%q}}}`, f.domain.ID)
	if out := call(read, query, 200); !strings.Contains(out, "192.0.2.1") {
		t.Fatal(out)
	}
	write := fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"record_manage","arguments":{"action":"add","domain_id":%q,"body":{"name":"www","type":"A","value":"192.0.2.3","ttl":300,"enabled":true}}}}`, f.domain.ID)
	if out := call(read, write, 200); !strings.Contains(out, "-32602") || f.provider.writes != 0 {
		t.Fatal(out)
	}
	if out := call(full, write, 200); !strings.Contains(out, `"isError":false`) || f.provider.writes != 1 {
		t.Fatal(out)
	}
	for _, input := range []string{
		`"action":"set_status","recordid":"r1","status":"0"`,
		`"action":"batch","batch_action":"group","groupid":"1","records":[{"RecordId":"r1"}]`,
		`"action":"batch_add","record":"a 192.0.2.1\nb 2001:db8::1"`,
		`"action":"batch_edit","edit_type":"value","type":"A","value":"192.0.2.2","records":[{"RecordId":"r1","Name":"www","Type":"A","TTL":600,"Status":"1"}]`,
		`"action":"edit_by_name","name":"www","type":"A","value":"192.0.2.50"`,
	} {
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"record_manage","arguments":{"domain_id":%q,%s}}}`, f.domain.ID, input)
		out := call(full, req, 200)
		if !strings.Contains(out, `"isError":false`) {
			t.Fatal(input, out)
		}
		var response struct {
			Result struct {
				StructuredContent struct{ Job struct{ ID string } }
			}
		}
		if err := json.Unmarshal([]byte(out), &response); err != nil {
			t.Fatal(err)
		}
		if id := response.Result.StructuredContent.Job.ID; id != "" {
			t.Cleanup(func() { a.Store.DB.Exec("DELETE FROM jobs WHERE id=?", id) })
		}
	}
}

func TestMCPOrderDefaultsAndActions(t *testing.T) {
	a := testAPI(t)
	_, session, csrf := testUser(t, a, "admin")
	token := requestAPI(a, "POST", "/api/v1/tokens", session, csrf, map[string]any{"name": "order", "scopes": []string{"admin", "dns:read", "dns:write"}, "days": 1})
	var auth struct{ Token string }
	if json.Unmarshal(token.Body.Bytes(), &auth) != nil || auth.Token == "" {
		t.Fatal(token.Code)
	}
	call := func(tool string, args map[string]any, wantError bool) map[string]any {
		t.Helper()
		input, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(input)))
		req.Header.Set("Authorization", "Bearer "+auth.Token)
		out := httptest.NewRecorder()
		a.Router.ServeHTTP(out, req)
		var response struct {
			Result *struct {
				IsError           bool
				StructuredContent map[string]any
			}
		}
		if json.Unmarshal(out.Body.Bytes(), &response) != nil || response.Result == nil || response.Result.IsError != wantError {
			t.Fatal(out.Body.String())
		}
		return response.Result.StructuredContent
	}
	account := call("cert_account_manage", map[string]any{"action": "add", "name": "test", "data": map[string]any{"provider": "tencent", "config": map[string]string{}}}, false)
	t.Cleanup(func() { a.Store.DB.Exec("DELETE FROM objects WHERE id=?", account["id"]) })
	create := func(size int, invalid bool) map[string]any {
		return call("cert_order_manage", map[string]any{"action": "add", "name": "order", "data": map[string]any{"account_id": account["id"], "domains": []string{"example.invalid"}, "key_size": size}}, invalid)
	}
	create(4096, true)
	filtered := call("list_provider_types", map[string]any{"category": "deploy", "type": "samwaf"}, false)
	if len(filtered["items"].([]any)) != 1 {
		t.Fatal("unexpected provider list")
	}
	flat := call("cert_order_manage", map[string]any{"action": "add", "aid": account["id"], "domains": []string{"flat.example.invalid"}, "keytype": "ECC", "keysize": "256"}, false)
	t.Cleanup(func() { a.Store.DB.Exec("DELETE FROM objects WHERE id=?", flat["id"]) })
	if flat["data"].(map[string]any)["key_size"] != float64(256) {
		t.Fatal(flat)
	}
	order := create(0, false)
	t.Cleanup(func() { a.Store.DB.Exec("DELETE FROM objects WHERE id=?", order["id"]) })
	data := order["data"].(map[string]any)
	if data["key_type"] != "rsa" || data["key_size"] != float64(2048) {
		t.Fatal(data)
	}
	updated := call("cert_order_manage", map[string]any{"action": "set_auto", "id": order["id"], "isauto": true}, false)
	if updated["data"].(map[string]any)["auto_renew"] != true {
		t.Fatal(updated)
	}
	call("cert_order_manage", map[string]any{"action": "batch", "act": "open", "ids": []any{order["id"]}}, false)
	reset := call("cert_order_manage", map[string]any{"action": "reset", "id": order["id"]}, false)
	if reset["active"] != true {
		t.Fatal(reset)
	}
}

func TestLoginTOTPFailureLimit(t *testing.T) {
	a := testAPI(t)
	user, _, _ := testUser(t, a, "admin")
	secret, err := a.Store.Box.Seal("totp:"+user.ID, []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Store.DB.Exec("UPDATE users SET totp_secret=?,totp_enabled=TRUE WHERE id=?", secret, user.ID); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 6; i++ {
		response := requestAPI(a, "POST", "/api/v1/auth/login", "", "", map[string]string{"username": user.Username, "password": "fixture-strong-password", "code": "invalid"})
		expected := "invalid_totp"
		if i >= 5 {
			expected = "rate_limited"
		}
		if !strings.Contains(response.Body.String(), expected) || response.Header().Get("Set-Cookie") != "" {
			t.Fatal(i, response.Body.String())
		}
	}
}
