package httpapi

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

type federationFixture struct {
	*API
	admin         store.User
	session, csrf string
	domain        store.Domain
}

func federationAPI(t *testing.T) *federationFixture {
	t.Helper()
	a := testAPI(t)
	a.Config.PublicURL = "https://localhost"
	a.Config.SecureCookies = true
	admin, session, csrf := testUser(t, a, "admin")
	account, err := a.Store.SaveAccount(t.Context(), store.Account{Name: "federation", Provider: "cloudflare", Config: map[string]string{"api_token": "fixture"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := a.Store.AddDomain(t.Context(), store.Domain{AccountID: account.ID, ProviderDomainID: "fixture", Name: "zone.example.test", ASCIIName: "zone.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Store.DB.Exec("DELETE FROM domains WHERE id=?", domain.ID)
		a.Store.DB.Exec("DELETE FROM provider_accounts WHERE id=?", account.ID)
	})
	return &federationFixture{a, admin, session, csrf, domain}
}

func (f *federationFixture) request(t *testing.T, method, path string, data any, status int, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, "/api/v1"+path, bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:23450"
	req.Header.Set("Origin", f.Config.PublicURL)
	if !strings.HasPrefix(path, "/auth/") && len(cookies) == 0 {
		req.Header.Set("X-CSRF-Token", f.csrf)
		req.AddCookie(&http.Cookie{Name: "dnsmgr_session", Value: f.session})
	}
	for _, c := range cookies {
		req.AddCookie(c)
		if c.Name == "dnsmgr_session" {
			if user, e := f.Store.Session(t.Context(), c.Value); e == nil {
				req.Header.Set("X-CSRF-Token", user.CSRF)
			}
		}
	}
	w := httptest.NewRecorder()
	f.Router.ServeHTTP(w, req)
	if w.Code != status {
		t.Fatalf("%s %s returned %d, want %d", method, strings.Split(path, "?")[0], w.Code, status)
	}
	return w
}

func (f *federationFixture) configure(t *testing.T, kind string, c store.IdentitySourceInput, subject string) string {
	t.Helper()
	path := "/identity-sources/" + kind
	f.request(t, "PUT", path, c, 200)
	t.Cleanup(func() { f.Store.DB.Exec("DELETE FROM identity_sources WHERE kind=?", kind) })
	w := f.request(t, "GET", "/identity-sources", nil, 200)
	if strings.Contains(w.Body.String(), c.Secret) {
		t.Fatal("secret in administrator response")
	}
	var ciphertext string
	if err := f.Store.DB.QueryRow("SELECT config_ciphertext FROM identity_sources WHERE kind=?", kind).Scan(&ciphertext); err != nil || strings.Contains(ciphertext, c.Secret) {
		t.Fatal("configuration not encrypted")
	}
	b := store.IdentityBindingInput{Version: 1, Username: f.admin.Username, Subject: subject}
	f.request(t, "POST", path+"/bindings", b, 409)
	b.Username = "external-" + f.admin.ID
	w = f.request(t, "POST", path+"/bindings", b, 201)
	var binding store.IdentityBinding
	if err := json.Unmarshal(w.Body.Bytes(), &binding); err != nil || binding.ID == "" {
		t.Fatal("missing binding id")
	}
	t.Cleanup(func() {
		f.Store.DB.Exec("DELETE FROM jobs WHERE owner_id=?", binding.ID)
		f.Store.DB.Exec("DELETE FROM users WHERE id=?", binding.ID)
	})
	b.Username += "-duplicate"
	f.request(t, "POST", path+"/bindings", b, 409)
	f.request(t, "POST", "/users/"+binding.ID+"/password", map[string]string{"new_password": f.admin.ID}, 403)
	f.request(t, "PATCH", "/users/"+binding.ID, map[string]any{"role": "admin", "username": b.Username, "enabled": true}, 403)
	return binding.ID
}

func testFederationCookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == name && cookie.Value != "" && cookie.HttpOnly && cookie.Secure && cookie.SameSite == http.SameSiteLaxMode {
			return cookie
		}
	}
	t.Fatalf("secure %s cookie missing", name)
	return nil
}

func TestFederationOIDC(t *testing.T) {
	f := federationAPI(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := cryptobox.RandomHex(20)
	type exchange struct{ nonce, challenge string }
	// A channel gives the fixture request an exact PKCE/nonce pair, including
	// when the Go race detector is enabled.
	params := make(chan exchange, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			send(w, 200, map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			send(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Use: "sig", Algorithm: "RS256"}}})
		case "/token":
			var expected exchange
			select {
			case expected = <-params:
			default:
				t.Error("duplicate code exchange")
				w.WriteHeader(401)
				return
			}
			code := r.FormValue("code")
			id, provided, ok := r.BasicAuth()
			if !ok || id != "console" || provided != secret || oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != expected.challenge || r.FormValue("redirect_uri") != f.callbackURL() {
				t.Error("client, redirect or PKCE mismatch")
				w.WriteHeader(401)
				return
			}
			claims := map[string]any{"iss": issuer, "sub": "subject-A", "aud": id, "nonce": expected.nonce, "groups": []string{"operators"}, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "email": f.admin.Username}
			switch code {
			case "audience":
				claims["aud"] = "elsewhere"
			case "nonce":
				claims["nonce"] = "wrong"
			case "other":
				claims["sub"] = "other"
			case "revoked":
				claims["groups"] = []string{"unknown"}
			case "issuer":
				claims["iss"] = issuer + "/mismatch"
			case "azp":
				claims["azp"] = "other"
			}
			payload, _ := json.Marshal(claims)
			signed, e := signer.Sign(payload)
			if e != nil {
				t.Error(e)
				w.WriteHeader(500)
				return
			}
			raw, e := signed.CompactSerialize()
			if e != nil {
				t.Error(e)
				w.WriteHeader(500)
				return
			}
			send(w, 200, map[string]any{"id_token": raw, "access_token": "local", "token_type": "Bearer"})
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	c := store.IdentitySourceInput{Enabled: true, Endpoint: server.URL, Account: "console", Secret: secret, CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), Mappings: []store.GroupMapping{{Group: "operators", DomainID: f.domain.ID, Write: true}}}
	id := f.configure(t, "oidc", c, "subject-A")
	grantURL := "/users/" + id + "/record-grants/" + f.domain.ID
	var state store.RecordGrantState
	if err = json.Unmarshal(f.request(t, "GET", grantURL, nil, 200).Body.Bytes(), &state); err != nil || !state.External {
		t.Fatal("missing external pre-grant editor")
	}
	rules := []store.RecordGrantRule{{Name: "dev", Types: []string{"A"}, Actions: []string{"read", "update"}, Subtree: true}}
	response := f.request(t, "PUT", grantURL, ReplaceRecordGrantsRequest{Revision: state.Revision, Rules: rules}, 200)
	if err = json.Unmarshal(response.Body.Bytes(), &state); err != nil || len(state.Permissions) != 0 || !state.Restricted {
		t.Fatal("pre-grant elevated baseline")
	}
	begin := func() (*http.Cookie, url.Values) {
		t.Helper()
		w := f.request(t, "POST", "/auth/login/oidc", struct{}{}, 200)
		var reply struct{ URL string }
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		auth, err := url.Parse(reply.URL)
		if err != nil {
			t.Fatal(err)
		}
		q := auth.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" || q.Get("state") == "" || q.Get("response_type") != "code" {
			t.Fatal("invalid authorization request")
		}
		t.Cleanup(func() {
			f.Store.DB.Exec("DELETE FROM oidc_consumed WHERE state_hash=?", cryptobox.Hash(q.Get("state")))
		})
		return testFederationCookie(t, w, oidcCookie), q
	}
	finish := func(cookie *http.Cookie, state, code string, allowed bool) *httptest.ResponseRecorder {
		t.Helper()
		w := f.request(t, "GET", "/auth/login/oidc/callback?state="+state+"&code="+code, nil, 303, cookie)
		want := "/login?federation=failed"
		if allowed {
			want = "/"
		}
		if w.Header().Get("Location") != want || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("unexpected OIDC result for %s", code)
		}
		return w
	}
	olderCookie, olderParams := begin()
	var deviceSecret string
	for _, code := range []string{"audience", "nonce", "issuer", "azp", "other", "valid", "revoked"} {
		cookie, q := begin()
		state := q.Get("state")
		finish(cookie, "invalid", code, false)
		params <- exchange{q.Get("nonce"), q.Get("code_challenge")}
		w := finish(cookie, state, code, code == "valid")
		if len(params) != 0 {
			t.Fatalf("missing token exchange for %s", code)
		}
		finish(cookie, state, code, false)
		if code == "valid" {
			session := testFederationCookie(t, w, "dnsmgr_session")
			if session.MaxAge > 900 {
				t.Fatal("long external session")
			}
			p, err := f.Store.Session(t.Context(), session.Value)
			if err != nil || p.User.ID != id || p.Admin() {
				t.Fatal("unexpected account")
			}
			for _, test := range []struct {
				host, typ, action string
				ok                bool
			}{{"api.dev", "A", "update", true}, {"notdev", "A", "update", false}, {"dev", "AAAA", "update", false}, {"dev", "A", "delete", false}} {
				permitted, e := f.Store.CanRecord(t.Context(), p, f.domain.ID, test.host, test.typ, test.action)
				if e != nil || permitted != test.ok {
					t.Fatalf("record boundary: %v: %v %v", test, permitted, e)
				}
			}
			if full, e := f.Store.CanDomain(t.Context(), p, f.domain.ID, "dns:write"); e != nil || full {
				t.Fatal("subtree broadened")
			}
			f.request(t, "GET", "/identity-sources", nil, 403, session)
			f.request(t, "GET", "/passkeys", nil, 403, session)
			f.request(t, "POST", "/domains/"+f.domain.ID+"/login-links", struct{}{}, 403, session)
			_, err = f.Store.CreateJob(t.Context(), store.Job{OwnerID: id, Kind: "record_batch", DomainID: f.domain.ID, Payload: json.RawMessage("{}"), Submission: store.Submission(p)})
			if err != nil {
				t.Fatal(err)
			}
			f.request(t, "POST", "/auth/totp/enroll", map[string]string{}, 403, session)
			w = f.request(t, "POST", "/tokens", map[string]any{"name": "test", "days": 7, "scopes": []string{"dns:read"}}, 201, session)
			var created struct{ ID, Token string }
			if err = json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.Token == "" {
				t.Fatal("missing token")
			}
			if _, e := f.Store.Token(t.Context(), created.Token); e != nil {
				t.Fatal(e)
			}
			var expires time.Time
			if err = f.Store.DB.QueryRow("SELECT expires_at FROM api_tokens WHERE id=?", created.ID).Scan(&expires); err != nil || time.Until(expires) > externalTTL {
				t.Fatal("token can outlive identity assertion")
			}
			release, e := f.Store.LockResources(t.Context(), []string{"dns-account:" + f.domain.AccountID, "user-grants:" + id})
			if e != nil {
				t.Fatal(e)
			}
			_, deviceSecret, err = f.Store.IssueDDNS(t.Context(), store.DDNSToken{
				UserID: id, DomainID: f.domain.ID, AccountID: f.domain.AccountID, Provider: "cloudflare", ProviderDomainID: "fixture",
				RecordID: "fixture-id", Hostname: "api.dev." + f.domain.ASCIIName, Type: "A", Label: "device", ExpiresAt: expires,
			})
			release()
			if err != nil {
				t.Fatal(err)
			}
			if _, e = f.Store.ActiveDDNS(t.Context(), deviceSecret); e != nil {
				t.Fatal(e)
			}
		}
	}
	// Finishing an older authorization after removal must not restore the
	// previous group or any of its credentials, even with a valid ID token.
	params <- exchange{olderParams.Get("nonce"), olderParams.Get("code_challenge")}
	finish(olderCookie, olderParams.Get("state"), "valid", false)
	if _, e := f.Store.ActiveDDNS(t.Context(), deviceSecret); e == nil {
		t.Fatal("device credential survived removal")
	}
	for query, expected := range map[string]int{
		"SELECT COUNT(*) FROM sessions WHERE user_id=?":                        0,
		"SELECT COUNT(*) FROM api_tokens WHERE user_id=?":                      0,
		"SELECT COUNT(*) FROM domain_grants WHERE user_id=?":                   0,
		"SELECT COUNT(*) FROM record_grants WHERE user_id=?":                   1,
		"SELECT COUNT(*) FROM jobs WHERE owner_id=? AND cancel_requested=TRUE": 1,
	} {
		var count int
		if err = f.Store.DB.QueryRow(query, id).Scan(&count); err != nil || count != expected {
			t.Fatalf("%s got %d: %v", query, count, err)
		}
	}
	cookie, q := begin()
	c.Version = 1
	c.Enabled = false
	c.Secret = ""
	f.request(t, "PUT", "/identity-sources/oidc", c, 200)
	finish(cookie, q.Get("state"), "valid", false)
	f.request(t, "POST", "/auth/login/oidc", struct{}{}, 503)
	f.request(t, "DELETE", "/identity-sources/oidc/bindings/"+id, nil, 200)
	if _, err = f.Store.User(t.Context(), id); err == nil {
		t.Fatal("removed identity still exists")
	}
}

func TestFederationManagementBoundary(t *testing.T) {
	f := federationAPI(t)
	f.request(t, "GET", "/identity-sources", nil, 200)
	if _, err := f.Store.DB.Exec("UPDATE domains SET quicklogin_enabled=TRUE WHERE id=?", f.domain.ID); err != nil {
		t.Fatal(err)
	}
	token, err := store.ID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Store.DB.Exec("INSERT INTO api_tokens(id,user_id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?,?,?,?,UTC_TIMESTAMP(6),?)", token, f.admin.ID, "admin", cryptobox.Hash(token), []byte("[\"admin\"]"), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	quick, _, err := f.Store.CreateSession(t.Context(), f.admin, f.domain.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, restricted, _ := testUser(t, f.API, "restricted")
	for _, tc := range []struct{ method, url string }{{"GET", "/identity-sources"}, {"PUT", "/identity-sources/oidc"}, {"POST", "/identity-sources/ldap/bindings"}, {"DELETE", "/identity-sources/oidc/bindings/" + f.admin.ID}} {
		for _, session := range []string{quick, restricted} {
			f.request(t, tc.method, tc.url, struct{}{}, 403, &http.Cookie{Name: "dnsmgr_session", Value: session})
		}
		req := httptest.NewRequest(tc.method, "/api/v1"+tc.url, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		out := httptest.NewRecorder()
		f.Router.ServeHTTP(out, req)
		if out.Code != 403 {
			t.Fatalf("token accepted by %s %s: %d", tc.method, tc.url, out.Code)
		}
		if w := requestAPI(f.API, tc.method, "/api/v1"+tc.url, "", "", nil); w.Code != 401 {
			t.Fatal("unauthenticated management")
		}
		if tc.method != "GET" {
			req = httptest.NewRequest(tc.method, "/api/v1"+tc.url, nil)
			req.Header.Set("Origin", f.Config.PublicURL)
			req.AddCookie(&http.Cookie{Name: "dnsmgr_session", Value: f.session})
			out = httptest.NewRecorder()
			f.Router.ServeHTTP(out, req)
			if out.Code != 403 {
				t.Fatalf("missing CSRF accepted: %s", tc.url)
			}
		}
	}
	for _, path := range []string{"/auth/login/oidc", "/auth/login/ldap"} {
		if w := requestAPI(f.API, "POST", "/api/v1"+path, "", "", map[string]string{}); w.Code != 403 {
			t.Fatalf("cross-origin login %s accepted", path)
		}
		f.request(t, "POST", path, struct{}{}, 503)
	}
	f.request(t, "PUT", "/identity-sources/oidc", store.IdentitySourceInput{Endpoint: "https://issuer.example.test", Account: "console", Secret: token, Enabled: false}, 200)
	t.Cleanup(func() { f.Store.DB.Exec("DELETE FROM identity_sources WHERE kind='oidc'") })
	w := f.request(t, "GET", "/auth/login/federation", nil, 200)
	if strings.Contains(w.Body.String(), "issuer") || strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), "console") {
		t.Fatal("public endpoint exposed private metadata")
	}
	f.Config.SecureCookies = false
	f.request(t, "PUT", "/identity-sources/oidc", store.IdentitySourceInput{Endpoint: "https://issuer.example.test", Account: "console", Version: 1, Enabled: true}, 400)
}
