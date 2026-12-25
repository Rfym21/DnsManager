package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/redaction"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

type ddnsFixture struct {
	dns.Provider
	api                *API
	domain             store.Domain
	owner              store.User
	cookie, csrf, path string
	row                dns.Record
	writes             int
	afterRead          func()
}

func (f *ddnsFixture) GetRecord(_ context.Context, id string) (dns.Record, error) {
	if id != f.row.ID {
		return dns.Record{}, dns.ErrNotFound
	}
	if f.afterRead != nil {
		f.afterRead()
	}
	return f.row, nil
}
func (f *ddnsFixture) UpdateRecord(_ context.Context, id string, row dns.Record) (dns.Record, error) {
	if id != f.row.ID || row.Version != dns.RecordVersion(f.row) {
		return dns.Record{}, dns.ErrConflict
	}
	f.row = row
	f.writes++
	return row, nil
}

func newDDNS(t *testing.T) *ddnsFixture {
	t.Helper()
	t.Setenv("DDNS_ENABLED", "true")
	t.Setenv("DDNS_TRUSTED_PROXIES", "")
	a := testAPI(t)
	user, cookie, csrf := testUser(t, a, "admin")
	account, err := a.Store.SaveAccount(t.Context(), store.Account{Name: "ddns-fixture", Provider: "cloudflare", Config: map[string]string{}}, true)
	if err != nil {
		t.Fatal(err)
	}
	d, err := a.Store.AddDomain(t.Context(), store.Domain{AccountID: account.ID, ProviderDomainID: "zone", Name: "example.test", ASCIIName: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Store.DB.Exec("DELETE FROM domain_grants WHERE domain_id=?", d.ID)
		a.Store.DB.Exec("DELETE FROM domains WHERE id=?", d.ID)
		a.Store.DB.Exec("DELETE FROM provider_accounts WHERE id=?", account.ID)
	})
	f := &ddnsFixture{api: a, domain: d, owner: user, cookie: cookie, csrf: csrf, path: "/api/v1/domains/" + d.ID + "/ddns-tokens", row: dns.Record{ID: "r1", Name: "nas", Type: "A", Value: "192.0.2.4", TTL: 900, Line: "1", Remark: "keep", Proxied: true, Enabled: true, Metadata: json.RawMessage(`{"keep":true}`)}}
	a.DNSFactory = func(provider string, _ map[string]string, id, name string) (dns.Provider, error) {
		if provider != "cloudflare" || id != "zone" || name != d.ASCIIName {
			t.Fatal("unexpected provider scope")
		}
		return f, nil
	}
	return f
}
func (f *ddnsFixture) payload() DDNSCreateRequest {
	return DDNSCreateRequest{Label: "NAS", RecordID: f.row.ID, Hostname: "nas.example.test", Type: f.row.Type, Days: 30}
}
func (f *ddnsFixture) issue(t *testing.T) DDNSIssued {
	t.Helper()
	w := requestAPI(f.api, "POST", f.path, f.cookie, f.csrf, f.payload())
	var result DDNSIssued
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &result) != nil || !ddnsSecret.MatchString(result.Token) || result.Item.ID == "" {
		t.Fatal("issue failed", w.Code)
	}
	return result
}
func (f *ddnsFixture) update(t *testing.T, secret, params, peer, xff string, want int) string {
	t.Helper()
	r := httptest.NewRequest("GET", "/ddns/update?token="+secret+"&"+params, nil)
	r.RemoteAddr = peer
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	w := httptest.NewRecorder()
	f.api.Router.ServeHTTP(w, r)
	if w.Code != want || want != 200 && w.Body.String() != "KO" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || strings.Contains(w.Body.String(), secret) || r.URL.RawQuery != "" {
		t.Fatalf("unexpected DDNS reply, got %d want %d", w.Code, want)
	}
	return w.Body.String()
}

const ddnsPeer = "192.0.2.30:1234"
const ddnsQuery = "domains=nas.example.test"

func TestDDNSRouterLifecycle(t *testing.T) {
	f := newDDNS(t)
	issued := f.issue(t)
	secret := issued.Token
	var hash string
	if err := f.api.Store.DB.QueryRow("SELECT token_hash FROM ddns_tokens WHERE id=?", issued.Item.ID).Scan(&hash); err != nil || hash != cryptobox.Hash(secret) {
		t.Fatal("missing digest", err)
	}
	w := requestAPI(f.api, "GET", f.path, f.cookie, "", nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), hash) || !strings.Contains(w.Body.String(), issued.Item.ID) {
		t.Fatal("invalid device listing")
	}
	want := f.row
	want.Version = dns.RecordVersion(f.row)
	want.Value = "192.0.2.18"
	q := ddnsQuery + "&ip=192.0.2.18"
	if f.update(t, secret, q+"&verbose=true", ddnsPeer, "", 200) != "OK\n192.0.2.18\n\nUPDATED" || !reflect.DeepEqual(f.row, want) {
		t.Fatal("record attributes changed")
	}
	if f.update(t, secret, q, ddnsPeer, "", 200) != "OK" || f.writes != 1 {
		t.Fatal("duplicate write")
	}
	path := f.path + "/" + issued.Item.ID
	w = requestAPI(f.api, "POST", path+"/rotate", f.cookie, f.csrf, struct{}{})
	var rotated DDNSIssued
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rotated) != nil || rotated.Token == secret || !issued.Item.ExpiresAt.Equal(rotated.Item.ExpiresAt) {
		t.Fatal("rotation failed", w.Code)
	}
	f.update(t, secret, ddnsQuery, ddnsPeer, "", 403)
	f.update(t, rotated.Token, ddnsQuery, ddnsPeer, "", 200)
	if f.row.Value != "192.0.2.30" || f.writes != 2 {
		t.Fatal("direct address inference")
	}
	t.Setenv("DDNS_ENABLED", "false")
	f.update(t, rotated.Token, q, ddnsPeer, "", 503)
	if requestAPI(f.api, "POST", f.path, f.cookie, f.csrf, f.payload()).Code != 503 || requestAPI(f.api, "DELETE", path, f.cookie, f.csrf, nil).Code != 200 {
		t.Fatal("disabled mode must allow revocation only")
	}
	t.Setenv("DDNS_ENABLED", "true")
	f.update(t, rotated.Token, q, ddnsPeer, "", 403)
	if requestAPI(f.api, "POST", path+"/rotate", f.cookie, f.csrf, struct{}{}).Code != 409 {
		t.Fatal("revoked device rotated")
	}
	rows, err := f.api.Store.DB.Query("SELECT action,resource_id,request_id,detail FROM audit_events WHERE actor_id=?", f.owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var action, id, req, detail string
		if err = rows.Scan(&action, &id, &req, &detail); err != nil {
			t.Fatal(err)
		}
		seen[action] = true
		for _, s := range []string{secret, hash, rotated.Token} {
			if strings.Contains(id+req+detail, s) {
				t.Fatal("secret leaked to audit")
			}
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ddns.issue", "ddns.updated", "ddns.unchanged", "ddns.rotate", "ddns.revoke"} {
		if !seen[name] {
			t.Fatal("missing audit", name)
		}
	}
	for _, value := range []any{map[string]string{"note": "update?token=" + secret}, map[string]any{"text": []any{"route " + secret}}} {
		raw, _ := json.Marshal(redaction.Value(value))
		if strings.Contains(string(raw), secret) {
			t.Fatal("unredacted credential")
		}
	}
}

func TestDDNSNASIPv6AndProxyTrust(t *testing.T) {
	f := newDDNS(t)
	f.row.Type = "AAAA"
	f.row.Value = "2001:db8::4"
	f.row.Values = []string{f.row.Value}
	secret := f.issue(t).Token
	for _, arg := range []string{"domains=nas.example.test,other.example.test", ddnsQuery + "&domains=nas.example.test", ddnsQuery + "&ip=192.0.2.15&ipv6=2001:db8::1", ddnsQuery + "&ipv6=::ffff:192.0.2.1", ddnsQuery + "&ipv6=fe80::1%25eth0", ddnsQuery + "&ip=127.0.0.1", ddnsQuery + "&ip=10.0.0.1", ddnsQuery + "&ip=bad", ddnsQuery + "&ip=192.0.2.5&ip=192.0.2.6", ddnsQuery + "&token=bad", ddnsQuery + "&clear=true", ddnsQuery + "&ttl=1", ddnsQuery + "&ipv6=%ZZ"} {
		f.update(t, secret, arg, ddnsPeer, "", 400)
	}
	f.update(t, secret, ddnsQuery, ddnsPeer, "2001:db8::1", 400)
	f.update(t, secret, ddnsQuery, ddnsPeer, "", 403)
	f.update(t, secret, "domains=notnas.example.test&ipv6=2001:db8::1", ddnsPeer, "", 403)
	t.Setenv("DDNS_TRUSTED_PROXIES", "0.0.0.0/0")
	f.update(t, secret, ddnsQuery, ddnsPeer, "", 503)
	t.Setenv("DDNS_TRUSTED_PROXIES", "192.0.2.30/32")
	f.update(t, secret, ddnsQuery, ddnsPeer, "", 400)
	f.update(t, secret, ddnsQuery, ddnsPeer, "2001:db8::1, 2001:db8::2", 400)
	f.update(t, secret, ddnsQuery, ddnsPeer, "2001:db8::8", 200)
	if f.row.Value != "2001:db8::8" || f.row.Values[0] != f.row.Value {
		t.Fatal("wrong inferred IPv6")
	}
	if f.update(t, secret, ddnsQuery+"&ipv6=2001:0db8::8&verbose=true", ddnsPeer, "192.0.2.50", 200) != "OK\n\n2001:db8::8\nNOCHANGE" || f.writes != 1 {
		t.Fatal("equivalent IPv6 changed")
	}
	f.update(t, secret, ddnsQuery+"&ipv6=2001:db8::9", ddnsPeer, "192.0.2.50", 200)
	if f.row.Value != "2001:db8::9" || f.writes != 2 {
		t.Fatal("explicit IPv6")
	}
}

func TestDDNSDeviceIsolation(t *testing.T) {
	f := newDDNS(t)
	if requestAPI(f.api, "POST", f.path, f.cookie, "", f.payload()).Code != 403 {
		t.Fatal("no CSRF")
	}
	if _, err := f.api.Store.DB.Exec("UPDATE domains SET quicklogin_enabled=TRUE WHERE id=?", f.domain.ID); err != nil {
		t.Fatal(err)
	}
	quick, csrf, err := f.api.Store.CreateSession(t.Context(), f.owner, f.domain.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if requestAPI(f.api, "POST", f.path, quick, csrf, f.payload()).Code != 403 {
		t.Fatal("domain session issued credentials")
	}
	issued := f.issue(t)
	apiToken := requestAPI(f.api, "POST", "/api/v1/tokens", f.cookie, f.csrf, map[string]any{"name": "normal", "days": 1, "scopes": []string{"admin", "dns:read", "dns:write"}})
	var normal struct{ Token string }
	if apiToken.Code != 201 || json.Unmarshal(apiToken.Body.Bytes(), &normal) != nil || normal.Token == "" {
		t.Fatal("api creation")
	}
	for _, tc := range []struct {
		method, path, token string
		code                int
	}{{"GET", f.path, normal.Token, 403}, {"GET", "/api/v1/auth/me", issued.Token, 401}, {"POST", "/mcp", issued.Token, 401}, {"POST", "/api/domain", issued.Token, 403}} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		f.api.Router.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatalf("credential confusion %s %d", tc.path, w.Code)
		}
	}
	f.update(t, normal.Token, ddnsQuery, ddnsPeer, "", 400)
	if requestAPI(f.api, "GET", "/api/v1/auth/me", issued.Token, "", nil).Code != 401 {
		t.Fatal("device became a session")
	}
	if requestAPI(f.api, http.MethodGet, "/ddns/update/?token="+issued.Token, "", "", nil).Code != 404 {
		t.Fatal("SPA fallback")
	}
}

func TestDDNSRecreatedExpiredAndRateLimit(t *testing.T) {
	f := newDDNS(t)
	issued := f.issue(t)
	f.row.ID = "new-id"
	f.update(t, issued.Token, ddnsQuery, ddnsPeer, "", 403)
	f.row.ID = "r1"
	f.row.Name = "renamed"
	f.update(t, issued.Token, ddnsQuery, ddnsPeer, "", 403)
	f.row.Name = "nas"
	f.row.Values = []string{f.row.Value, "192.0.2.5"}
	f.update(t, issued.Token, ddnsQuery, ddnsPeer, "", 403)
	if f.writes != 0 {
		t.Fatal("rebound or ambiguous device modified a record")
	}
	f.row.Values = nil
	if _, err := f.api.Store.DB.Exec("UPDATE ddns_tokens SET expires_at=? WHERE id=?", time.Now().Add(-time.Minute), issued.Item.ID); err != nil {
		t.Fatal(err)
	}
	f.update(t, issued.Token, ddnsQuery, ddnsPeer, "", 403)
	live := f.issue(t)
	for i := 0; i < 10; i++ {
		f.update(t, live.Token, ddnsQuery, ddnsPeer, "", 200)
	}
	f.update(t, live.Token, ddnsQuery, "192.0.2.31:3210", "", 429)
	if f.writes != 1 {
		t.Fatal("idempotence")
	}
}

func TestDDNSDelegationAndRevocation(t *testing.T) {
	f := newDDNS(t)
	admin := store.Principal{User: f.owner}
	adminCookie, adminCSRF := f.cookie, f.csrf
	u, cookie, csrf := testUser(t, f.api, "restricted")
	f.cookie, f.csrf = cookie, csrf
	if requestAPI(f.api, "POST", f.path, cookie, csrf, f.payload()).Code != 403 {
		t.Fatal("created without grant")
	}
	apply := func(host string, actions ...string) {
		s := f.api.Store
		g, err := s.RecordGrants(t.Context(), u.ID, f.domain.ID)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.ReplaceRecordGrants(t.Context(), admin, u.ID, f.domain.ID, g.Revision, []store.RecordGrantRule{{Name: host, Types: []string{"A"}, Actions: actions}}, false, "")
		if err != nil {
			t.Fatal(err)
		}
	}
	apply("nas", "read", "update")
	other := f.payload()
	other.Hostname = "notnas.example.test"
	if requestAPI(f.api, "POST", f.path, cookie, csrf, other).Code != 403 {
		t.Fatal("cross-host issue")
	}
	issued := f.issue(t)
	f.update(t, issued.Token, ddnsQuery, ddnsPeer, "", 200)
	if requestAPI(f.api, "POST", f.path+"/"+issued.Item.ID+"/rotate", adminCookie, adminCSRF, struct{}{}).Code != 403 {
		t.Fatal("cross-user rotation")
	}
	apply("other", "read", "update")
	if strings.Contains(requestAPI(f.api, "GET", f.path, cookie, "", nil).Body.String(), issued.Item.ID) {
		t.Fatal("hidden metadata")
	}
	apply("nas", "read", "update")
	f.update(t, issued.Token, ddnsQuery, ddnsPeer, "", 403)
	issued = f.issue(t)
	f.afterRead = func() {
		if _, err := f.api.Store.DB.Exec("UPDATE users SET enabled=FALSE WHERE id=?", u.ID); err != nil {
			t.Fatal(err)
		}
	}
	f.update(t, issued.Token, ddnsQuery+"&ip=192.0.2.44", ddnsPeer, "", 403)
	if f.writes != 1 {
		t.Fatal("credential survived revocation")
	}
	if requestAPI(f.api, "DELETE", f.path+"/"+issued.Item.ID, adminCookie, adminCSRF, nil).Code != 200 {
		t.Fatal("admin revocation failed")
	}
}

func TestDDNSGuardRemovesRequestCredentials(t *testing.T) {
	t.Setenv("DDNS_ENABLED", "true")
	t.Setenv("DDNS_TRUSTED_PROXIES", "")
	limiter := &ddnsLimiter{}
	seen := false
	h := limiter.guard(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = true
		if r.RequestURI != "/ddns/update" || r.URL.RawQuery != "" {
			t.Fatal("unsafe request URI in application")
		}
	}))
	r := httptest.NewRequest("GET", "/ddns/update?domains=nas.example.test&token=ddns_"+strings.Repeat("a", 64), nil)
	h.ServeHTTP(httptest.NewRecorder(), r)
	if !seen {
		t.Fatal("device request rejected")
	}
}
