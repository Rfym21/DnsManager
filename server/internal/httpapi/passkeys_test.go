package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

const (
	passkeyLoginURL        = "/api/v1/auth/login/passkey"
	passkeyManageURL       = "/api/v1/passkeys"
	passkeyRegisterURL     = passkeyManageURL + "/register"
	passkeyFixturePassword = "fixture-strong-password"
)

type passkeyOptions struct {
	ID        string `json:"challenge_id"`
	PublicKey struct {
		Challenge        string `json:"challenge"`
		UserVerification string `json:"userVerification"`
		Selection        struct {
			UserVerification string `json:"userVerification"`
			ResidentKey      string `json:"residentKey"`
		} `json:"authenticatorSelection"`
	} `json:"publicKey"`
}

func readPasskeyOptions(t *testing.T, w *httptest.ResponseRecorder) passkeyOptions {
	t.Helper()
	var options passkeyOptions
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &options) != nil || options.ID == "" || options.PublicKey.Challenge == "" {
		t.Fatalf("challenge %d: %s", w.Code, w.Body.String())
	}
	if options.PublicKey.UserVerification != "required" && (options.PublicKey.Selection.UserVerification != "required" || options.PublicKey.Selection.ResidentKey != "required") {
		t.Fatal("user verification or discoverability not enforced")
	}
	return options
}

// Exercise both WebAuthn ceremonies with a fresh ES256 software authenticator.
// No server validation hooks or pre-seeded credentials are used.
type passkeyDevice struct {
	key    *ecdsa.PrivateKey
	id     []byte
	handle string
}

func newPasskeyDevice(t *testing.T, userID string) passkeyDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	if _, err = rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return passkeyDevice{key, id, userID}
}
func (d passkeyDevice) response(t *testing.T, options passkeyOptions, origin string, register bool, counter uint32) map[string]any {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	ceremony := "webauthn.get"
	if register {
		ceremony = "webauthn.create"
	}
	client, err := json.Marshal(map[string]any{"type": ceremony, "origin": origin, "challenge": options.PublicKey.Challenge, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	response := map[string]any{"clientDataJSON": encode(client)}
	rp := sha256.Sum256([]byte("localhost"))
	data := append(rp[:], byte(0x05)) // UP and UV
	data = binary.BigEndian.AppendUint32(data, counter)
	if register {
		data[32] |= 0x40 // attested credential data
		data = append(data, make([]byte, 16)...)
		data = binary.BigEndian.AppendUint16(data, uint16(len(d.id)))
		data = append(data, d.id...)
		cose, e := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: d.key.X.FillBytes(make([]byte, 32)), -3: d.key.Y.FillBytes(make([]byte, 32))})
		if e != nil {
			t.Fatal(e)
		}
		attestation, e := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": append(data, cose...)})
		if e != nil {
			t.Fatal(e)
		}
		response["attestationObject"] = encode(attestation)
	} else {
		hash := sha256.Sum256(client)
		digest := sha256.Sum256(append(data, hash[:]...))
		sig, e := ecdsa.SignASN1(rand.Reader, d.key, digest[:])
		if e != nil {
			t.Fatal(e)
		}
		response["authenticatorData"] = encode(data)
		response["signature"] = encode(sig)
		response["userHandle"] = encode([]byte(d.handle))
	}
	return map[string]any{"challenge_id": options.ID, "credential": map[string]any{"id": encode(d.id), "rawId": encode(d.id), "type": "public-key", "response": response, "clientExtensionResults": map[string]any{}}}
}
func passkeyEnrollment(name, code string) map[string]string {
	return map[string]string{"name": name, "current_password": passkeyFixturePassword, "code": code}
}
func (d passkeyDevice) register(t *testing.T, a *API, token, csrf, name, code string) string {
	t.Helper()
	begin := requestAPI(a, "POST", passkeyRegisterURL+"/begin", token, csrf, passkeyEnrollment(name, code))
	body := d.response(t, readPasskeyOptions(t, begin), a.Config.PublicURL, true, 0)
	finish := requestAPI(a, "POST", passkeyRegisterURL+"/finish", token, csrf, body)
	var key store.Passkey
	if finish.Code != 201 || json.Unmarshal(finish.Body.Bytes(), &key) != nil || key.ID == "" || !key.Active || key.Name != name {
		t.Fatalf("registration %d %s", finish.Code, finish.Body.String())
	}
	if replay := requestAPI(a, "POST", passkeyRegisterURL+"/finish", token, csrf, body); replay.Code != 400 {
		t.Fatal("registration replay", replay.Code)
	}
	return key.ID
}
func (d passkeyDevice) login(t *testing.T, a *API, counter uint32, origin, code string) *httptest.ResponseRecorder {
	t.Helper()
	options := readPasskeyOptions(t, requestAPI(a, "POST", passkeyLoginURL+"/begin", "", "", map[string]string{}))
	body := d.response(t, options, origin, false, counter)
	body["code"] = code
	return requestAPI(a, "POST", passkeyLoginURL+"/finish", "", "", body)
}
func passkeyCookie(t *testing.T, result *httptest.ResponseRecorder) string {
	t.Helper()
	if result.Code != 200 {
		t.Fatal(result.Code, result.Body.String())
	}
	for _, cookie := range result.Result().Cookies() {
		if cookie.Name == "dnsmgr_session" && cookie.HttpOnly && cookie.Value != "" {
			return cookie.Value
		}
	}
	t.Fatal("missing session cookie")
	return ""
}

func TestPasskeyMultipleDevicesAndLocalRecovery(t *testing.T) {
	a := testAPI(t)
	a.Config.PasskeyEnabled = true
	user, token, csrf := testUser(t, a, "admin")
	other, otherToken, otherCSRF := testUser(t, a, "restricted")
	first, second := newPasskeyDevice(t, user.ID), newPasskeyDevice(t, user.ID)
	one := first.register(t, a, token, csrf, "laptop", "")
	two := second.register(t, a, token, csrf, "mobile", "")
	firstSession := passkeyCookie(t, first.login(t, a, 1, a.Config.PublicURL, ""))
	secondSession := passkeyCookie(t, second.login(t, a, 1, a.Config.PublicURL, ""))
	if w := first.login(t, a, 1, a.Config.PublicURL, ""); w.Code != 401 {
		t.Fatal("stale signature counter", w.Code)
	}
	list := requestAPI(a, "GET", passkeyManageURL, token, "", nil)
	if list.Code != 200 || !strings.Contains(list.Body.String(), one) || !strings.Contains(list.Body.String(), two) || !strings.Contains(list.Body.String(), "last_used_at") {
		t.Fatal(list.Code, list.Body.String())
	}
	for _, hidden := range []string{"credential", "signature", "attestation", base64.RawURLEncoding.EncodeToString(first.id), user.PasswordHash} {
		if strings.Contains(list.Body.String(), hidden) {
			t.Fatal("credential data disclosed")
		}
	}
	if w := requestAPI(a, "GET", passkeyManageURL, otherToken, "", nil); w.Code != 200 || strings.Contains(w.Body.String(), one) {
		t.Fatal("cross-user read", w.Code)
	}
	path := passkeyManageURL + "/" + one + "/revoke"
	proof := map[string]string{"current_password": passkeyFixturePassword}
	if w := requestAPI(a, "POST", path, otherToken, otherCSRF, proof); w.Code != 404 {
		t.Fatal("cross-user revoke", w.Code)
	}
	if w := requestAPI(a, "POST", path, token, csrf, map[string]string{}); w.Code != 403 {
		t.Fatal("revoked without proof", w.Code)
	}
	if w := requestAPI(a, "POST", path, token, csrf, proof); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := requestAPI(a, "GET", "/api/v1/auth/me", firstSession, "", nil); w.Code != 401 {
		t.Fatal("revoked session survived", w.Code)
	}
	if w := requestAPI(a, "GET", "/api/v1/auth/me", secondSession, "", nil); w.Code != 200 {
		t.Fatal("independent session lost", w.Code)
	}
	if w := first.login(t, a, 2, a.Config.PublicURL, ""); w.Code != 401 {
		t.Fatal("revoked credential accepted", w.Code)
	}
	passkeyCookie(t, second.login(t, a, 2, a.Config.PublicURL, ""))
	otherDevice := newPasskeyDevice(t, other.ID)
	otherDevice.register(t, a, otherToken, otherCSRF, "tablet", "")
	restricted := passkeyCookie(t, otherDevice.login(t, a, 1, a.Config.PublicURL, ""))
	if w := requestAPI(a, "GET", "/api/v1/users", restricted, "", nil); w.Code != 403 {
		t.Fatal("restricted role elevated", w.Code)
	}
	a.Config.PasskeyEnabled = false
	if w := requestAPI(a, "POST", passkeyLoginURL+"/begin", "", "", map[string]string{}); w.Code != 503 {
		t.Fatal("disabled login", w.Code)
	}
	if w := requestAPI(a, "POST", passkeyManageURL+"/"+two+"/revoke", token, csrf, proof); w.Code != 200 {
		t.Fatal("cannot revoke final credential while disabled", w.Code)
	}
	passkeyCookie(t, requestAPI(a, "POST", "/api/v1/auth/login", "", "", map[string]string{"username": user.Username, "password": passkeyFixturePassword}))
}

func TestPasskeyOriginExpiryAndOneUse(t *testing.T) {
	a := testAPI(t)
	if w := requestAPI(a, "GET", passkeyLoginURL, "", "", nil); !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatal("enabled by default")
	}
	a.Config.PasskeyEnabled = true
	user, token, csrf := testUser(t, a, "restricted")
	device := newPasskeyDevice(t, user.ID)
	for _, site := range []string{"http://site.invalid", "https://127.0.0.1", "https://site.invalid/path"} {
		a.Config.PublicURL = site
		if a.passkeyService() != nil {
			t.Fatal("unsafe origin", site)
		}
	}
	a.Config.PublicURL = "http://localhost"
	for _, origin := range []string{"", "https://wrong.invalid"} {
		r := httptest.NewRequest("POST", passkeyLoginURL+"/begin", strings.NewReader("{}"))
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		a.Router.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal("HTTP origin not enforced", w.Code)
		}
	}
	begin := func() passkeyOptions {
		return readPasskeyOptions(t, requestAPI(a, "POST", passkeyRegisterURL+"/begin", token, csrf, passkeyEnrollment("device", "")))
	}
	wrong := device.response(t, begin(), "https://wrong.invalid", true, 0)
	if w := requestAPI(a, "POST", passkeyRegisterURL+"/finish", token, csrf, wrong); w.Code != 400 {
		t.Fatal("wrong registration origin", w.Code)
	}
	different, otherCSRF, err := a.Store.CreateSession(t.Context(), user, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	swapped := device.response(t, begin(), a.Config.PublicURL, true, 0)
	if w := requestAPI(a, "POST", passkeyRegisterURL+"/finish", different, otherCSRF, swapped); w.Code != 400 {
		t.Fatal("registration moved to another session", w.Code)
	}
	device.register(t, a, token, csrf, "device", "")
	if w := device.login(t, a, 1, "https://wrong.invalid", ""); w.Code != 401 {
		t.Fatal("wrong assertion origin", w.Code)
	}
	login := func() passkeyOptions {
		return readPasskeyOptions(t, requestAPI(a, "POST", passkeyLoginURL+"/begin", "", "", map[string]string{}))
	}
	expired := login()
	if _, err = a.Store.DB.Exec("UPDATE passkey_challenges SET expires_at=? WHERE id=?", time.Now().UTC().Add(-time.Minute), expired.ID); err != nil {
		t.Fatal(err)
	}
	finish := func(body any) *httptest.ResponseRecorder {
		return requestAPI(a, "POST", passkeyLoginURL+"/finish", "", "", body)
	}
	if w := finish(device.response(t, expired, a.Config.PublicURL, false, 1)); w.Code != 400 {
		t.Fatal("expired challenge", w.Code)
	}
	options := login()
	body := device.response(t, options, a.Config.PublicURL, false, 1)
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for range 2 {
		wg.Go(func() { statuses <- finish(body).Code })
	}
	wg.Wait()
	close(statuses)
	counts := map[int]int{}
	for status := range statuses {
		counts[status]++
	}
	if counts[200] != 1 || counts[400] != 1 {
		t.Fatal("concurrent replay", counts)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(passkeyFixturePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Store.DB.Exec("UPDATE users SET password_hash=? WHERE id=?", string(hash), user.ID); err != nil {
		t.Fatal(err)
	}
	if w := device.login(t, a, 2, a.Config.PublicURL, ""); w.Code != 401 {
		t.Fatal("credential survived password reset", w.Code)
	}
}

func TestPasskeyTOTPAndCaptcha(t *testing.T) {
	// Security settings affect the entire instance. Always isolate this test.
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	a := testAPI(t)
	a.Config.PasskeyEnabled = true
	user, token, csrf := testUser(t, a, "admin")
	device := newPasskeyDevice(t, user.ID)
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "fixture", AccountName: user.Username})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := a.Store.Box.Seal("totp:"+user.ID, []byte(key.Secret()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Store.DB.Exec("UPDATE users SET totp_secret=?,totp_enabled=TRUE WHERE id=?", enc, user.ID); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(key.Secret(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if w := requestAPI(a, "POST", passkeyRegisterURL+"/begin", token, csrf, passkeyEnrollment("device", "")); w.Code != 403 {
		t.Fatal("registered without TOTP", w.Code)
	}
	id := device.register(t, a, token, csrf, "device", code)
	if w := requestAPI(a, "POST", passkeyManageURL+"/"+id+"/revoke", token, csrf, map[string]string{"current_password": passkeyFixturePassword}); w.Code != 403 {
		t.Fatal("revoked without TOTP", w.Code)
	}
	if w := device.login(t, a, 1, a.Config.PublicURL, ""); w.Code != 401 || !strings.Contains(w.Body.String(), "totp_required") {
		t.Fatal("login without TOTP", w.Code)
	}
	if w := device.login(t, a, 2, a.Config.PublicURL, "invalid"); w.Code != 401 {
		t.Fatal("invalid TOTP", w.Code)
	}
	passkeyCookie(t, device.login(t, a, 3, a.Config.PublicURL, code))
	if w := requestAPI(a, "POST", "/api/v1/auth/login", "", "", map[string]string{"username": user.Username, "password": passkeyFixturePassword}); w.Code != 401 {
		t.Fatal("local TOTP bypassed", w.Code)
	}
	passkeyCookie(t, requestAPI(a, "POST", "/api/v1/auth/login", "", "", map[string]string{"username": user.Username, "password": passkeyFixturePassword, "code": code}))
	begin := func(proof map[string]string) *httptest.ResponseRecorder {
		return requestAPI(a, "POST", passkeyLoginURL+"/begin", "", "", proof)
	}
	before := readPasskeyOptions(t, begin(map[string]string{}))
	if err = a.Store.SaveSetting(t.Context(), "security", map[string]any{"login_captcha": true}); err != nil {
		t.Fatal(err)
	}
	if w := requestAPI(a, "POST", passkeyLoginURL+"/finish", "", "", device.response(t, before, a.Config.PublicURL, false, 4)); w.Code != 400 {
		t.Fatal("captcha policy change ignored", w.Code)
	}
	if w := begin(map[string]string{}); w.Code != 400 {
		t.Fatal("missing captcha", w.Code)
	}
	var challenge struct{ Token string }
	if err = json.Unmarshal(requestAPI(a, "GET", "/api/v1/auth/captcha", "", "", nil).Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	raw, err := a.Store.Box.Open("login-captcha", challenge.Token)
	if err != nil {
		t.Fatal(err)
	}
	var captcha captchaToken
	if err = json.Unmarshal(raw, &captcha); err != nil {
		t.Fatal(err)
	}
	proof := map[string]string{"captcha_token": challenge.Token, "captcha_answer": captcha.Answer}
	after := readPasskeyOptions(t, begin(proof))
	if w := begin(proof); w.Code != 400 {
		t.Fatal("captcha replay", w.Code)
	}
	body := device.response(t, after, a.Config.PublicURL, false, 4)
	body["code"] = code
	passkeyCookie(t, requestAPI(a, "POST", passkeyLoginURL+"/finish", "", "", body))
}

func TestPasskeyAccountBoundaries(t *testing.T) {
	a := testAPI(t)
	a.Config.PasskeyEnabled = true
	u, token, csrf := testUser(t, a, "admin")
	path := passkeyRegisterURL + "/begin"
	if w := requestAPI(a, "POST", path, token, "", passkeyEnrollment("device", "")); w.Code != 403 {
		t.Fatal("missing CSRF", w.Code)
	}
	if w := requestAPI(a, "POST", path, token, csrf, map[string]string{"name": "device", "current_password": "invalid"}); w.Code != 403 {
		t.Fatal("bad proof", w.Code)
	}
	bearer, err := store.ID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Store.DB.Exec("INSERT INTO api_tokens(id,user_id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?,?,?,?,UTC_TIMESTAMP(6),?)", bearer, u.ID, "test", cryptobox.Hash(bearer), []byte(`["admin"]`), time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{passkeyManageURL, passkeyRegisterURL + "/begin", passkeyRegisterURL + "/finish", passkeyManageURL + "/id/revoke"} {
		method := "POST"
		if path == passkeyManageURL {
			method = "GET"
		}
		req := httptest.NewRequest(method, path, bytes.NewReader([]byte("{}")))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Origin", a.Config.PublicURL)
		w := httptest.NewRecorder()
		a.Router.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Fatal("API token accepted", path, w.Code)
		}
	}
	for _, p := range []store.Principal{
		{User: u, SessionHash: cryptobox.Hash(token), DomainID: "restricted-domain"},
		{User: store.User{Enabled: true, PasswordHash: "!federated"}, SessionHash: cryptobox.Hash(token)},
	} {
		req := httptest.NewRequest("GET", passkeyManageURL, nil)
		w := httptest.NewRecorder()
		a.listPasskeys(w, req.WithContext(context.WithValue(req.Context(), contextKey{}, p)))
		if w.Code != 403 {
			t.Fatal("non-local or domain session accepted", w.Code)
		}
	}
}

func TestPasskeyRevocationStopsQueuedWrites(t *testing.T) {
	a := testAPI(t)
	a.Config.PasskeyEnabled = true
	ctx := t.Context()
	u, token, csrf := testUser(t, a, "admin")
	device := newPasskeyDevice(t, u.ID)
	id := device.register(t, a, token, csrf, "phone", "")
	login := passkeyCookie(t, device.login(t, a, 1, a.Config.PublicURL, ""))
	p, err := a.Store.Session(ctx, login)
	if err != nil || p.PasskeyID != id {
		t.Fatal("passkey login lost credential attribution", err)
	}
	local, err := a.Store.Session(ctx, token)
	if err != nil || local.PasskeyID != "" {
		t.Fatal("ordinary login acquired passkey attribution", err)
	}
	job, err := a.Store.CreateJob(ctx, store.Job{Kind: "record_batch", OwnerID: u.ID, Payload: []byte(`{"operation":"create","domain_ids":["test-domain"],"records":[{"name":"www","type":"A","value":"192.0.2.1"}]}`), Submission: store.Submission(p)})
	if err != nil || job.Submission == nil || job.Submission.PasskeyID != id {
		t.Fatal("submission lost credential attribution", err)
	}
	if active, e := a.Store.PasskeyActive(ctx, u, id); e != nil || !active {
		t.Fatal("active key denied", e)
	}
	if data, e := json.Marshal(job); e != nil || bytes.Contains(data, []byte(id)) {
		t.Fatal("job exposed passkey context", e)
	}
	if w := requestAPI(a, "POST", passkeyManageURL+"/"+id+"/revoke", token, csrf, map[string]string{"current_password": passkeyFixturePassword}); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if active, e := a.Store.PasskeyActive(ctx, u, id); e != nil || active {
		t.Fatal("revoked key accepted", e)
	}
	runner := &automation.Runner{Store: a.Store}
	if _, err = runner.Handlers()[job.Kind](ctx, job); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("worker did not reject revoked credential before domain lookup", err)
	}
	if items, e := a.Store.JobItems(ctx, job.ID); e != nil || len(items) > 0 {
		t.Fatal("worker recorded a write after credential revocation", e)
	}
}

func TestPasskeyLoginThrottleAndSignature(t *testing.T) {
	a := testAPI(t)
	a.Config.PasskeyEnabled = true
	u, token, csrf := testUser(t, a, "admin")
	device := newPasskeyDevice(t, u.ID)
	device.register(t, a, token, csrf, "device", "")
	invalid := newPasskeyDevice(t, u.ID)
	invalid.id = device.id
	if w := invalid.login(t, a, 1, a.Config.PublicURL, ""); w.Code != 401 {
		t.Fatal("invalid assertion signature accepted", w.Code)
	}
	for i := range 5 {
		want := 403
		if i == 4 {
			want = 429
		}
		w := requestAPI(a, "POST", passkeyRegisterURL+"/begin", token, csrf, map[string]string{"name": "test", "current_password": "invalid"})
		if w.Code != want {
			t.Fatal("re-verification throttle", w.Code, want)
		}
	}
	if w := device.login(t, a, 2, a.Config.PublicURL, ""); w.Code != 429 {
		t.Fatal("passkey login bypassed throttle", w.Code)
	}
	if w := requestAPI(a, "POST", "/api/v1/auth/login", "", "", map[string]string{"username": u.Username, "password": passkeyFixturePassword}); w.Code != 429 {
		t.Fatal("local login bypassed throttle", w.Code)
	}
}
