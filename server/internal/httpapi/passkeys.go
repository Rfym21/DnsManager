package httpapi

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

func init() {
	registerLoginRoutes(func(a *API, r chi.Router) {
		r.Get("/auth/login/passkey", a.passkeyStatus)
		r.Post("/auth/login/passkey/begin", a.beginPasskeyLogin)
		r.Post("/auth/login/passkey/finish", a.finishPasskeyLogin)
	})
	registerFeatureRoutes(func(a *API, r chi.Router) {
		r.Get("/passkeys", a.listPasskeys)
		r.Post("/passkeys/register/begin", a.beginPasskeyRegistration)
		r.Post("/passkeys/register/finish", a.finishPasskeyRegistration)
		r.Post("/passkeys/{id}/revoke", a.revokePasskey)
	})
}

type passkeyUser struct {
	store.User
	credentials webauthn.Credentials
}

func (u passkeyUser) WebAuthnID() []byte                         { return []byte(u.ID) }
func (u passkeyUser) WebAuthnName() string                       { return u.Username }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.Username }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// Never derive the RP ID or allowed origins from Host or forwarded headers.
func (a *API) passkeyOrigin() string { return strings.TrimSuffix(a.Config.PublicURL, "/") }
func (a *API) passkeyService() *webauthn.WebAuthn {
	if !a.Config.PasskeyEnabled {
		return nil
	}
	origin := a.passkeyOrigin()
	site, err := url.Parse(origin)
	if err != nil || site.Hostname() == "" || site.User != nil || site.Path != "" || site.RawQuery != "" || site.Fragment != "" || site.Scheme != "https" && !(site.Scheme == "http" && site.Hostname() == "localhost") {
		return nil
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: 2 * time.Minute}
	service, err := webauthn.New(&webauthn.Config{
		RPID: site.Hostname(), RPDisplayName: "DNS Manager", RPOrigins: []string{origin},
		AttestationPreference:  protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
		Timeouts:               webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		return nil
	}
	return service
}

func (a *API) passkeyStatus(w http.ResponseWriter, _ *http.Request) {
	send(w, 200, map[string]bool{"enabled": a.passkeyService() != nil})
}

func (a *API) passkeyRequest(w http.ResponseWriter, r *http.Request) *webauthn.WebAuthn {
	service := a.passkeyService()
	if service == nil {
		a.fail(w, r, 503, "passkey_disabled", "当前站点未启用通行密钥，请使用本地密码登录")
		return nil
	}
	if r.Header.Get("Origin") != a.passkeyOrigin() {
		a.fail(w, r, 403, "forbidden", "请求来源不受信任")
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	return service
}

func passkeyLocal(user store.User) bool {
	_, err := bcrypt.Cost([]byte(user.PasswordHash))
	return user.Enabled && err == nil
}

func (a *API) passkeyOwner(w http.ResponseWriter, r *http.Request) bool {
	p := principal(r)
	if p.Token || p.SessionHash == "" || p.DomainID != "" || !passkeyLocal(p.User) {
		a.fail(w, r, 403, "forbidden", "仅限本地账户通过完整浏览器会话管理自己的通行密钥")
		return false
	}
	return true
}

func (a *API) listPasskeys(w http.ResponseWriter, r *http.Request) {
	if !a.passkeyOwner(w, r) {
		return
	}
	items, err := a.Store.Passkeys(r.Context(), principal(r).User, a.passkeyOrigin())
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]any{"enabled": a.passkeyService() != nil, "items": items})
}

// Keep login and local re-verification under the existing account/IP throttle.
func passkeyHost(r *http.Request) string { host, _, _ := net.SplitHostPort(r.RemoteAddr); return host }
func passkeyLimitKey(r *http.Request, u store.User) string {
	return cryptobox.Hash(strings.ToLower(u.Username) + "|" + passkeyHost(r))
}
func (a *API) passkeyAllowed(w http.ResponseWriter, r *http.Request, key string) bool {
	limited, err := a.Store.LoginLimited(r.Context(), key)
	if err != nil {
		a.internal(w, r, err)
		return false
	}
	if limited {
		a.fail(w, r, 429, "rate_limited", "验证失败次数过多，请 15 分钟后重试")
		return false
	}
	return true
}
func (a *API) passkeyRejected(w http.ResponseWriter, r *http.Request, key string, status int) {
	if err := a.Store.LoginFailure(r.Context(), key); err != nil {
		a.internal(w, r, err)
		return
	}
	if a.passkeyAllowed(w, r, key) {
		a.fail(w, r, status, "verification_failed", "身份验证失败，请检查登录凭据和动态口令")
	}
}
func (a *API) passkeyTOTP(w http.ResponseWriter, r *http.Request, user store.User, code, key string, status int) bool {
	if !user.TOTPEnabled {
		return true
	}
	if code == "" {
		a.fail(w, r, status, "totp_required", "请填写动态口令后重新验证")
		return false
	}
	secret, err := a.Store.Box.Open("totp:"+user.ID, user.TOTPSecret)
	if err != nil {
		a.internal(w, r, err)
		return false
	}
	if !totp.Validate(code, string(secret)) {
		a.passkeyRejected(w, r, key, status)
		return false
	}
	return true
}

type passkeyVerification struct {
	Current string `json:"current_password"`
	Code    string `json:"code"`
}

func (a *API) verifyPasskeyOwner(w http.ResponseWriter, r *http.Request, proof passkeyVerification) bool {
	u := principal(r).User
	key := passkeyLimitKey(r, u)
	if !a.passkeyAllowed(w, r, key) {
		return false
	}
	if proof.Current == "" || len(proof.Current) > 72 || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(proof.Current)) != nil {
		a.passkeyRejected(w, r, key, 403)
		return false
	}
	if !a.passkeyTOTP(w, r, u, proof.Code, key, 403) {
		return false
	}
	if err := a.Store.LoginSuccess(r.Context(), key); err != nil {
		a.internal(w, r, err)
		return false
	}
	return true
}

type passkeyChallenge struct {
	Session webauthn.SessionData
	// Only registration challenges contain a verified principal and device name.
	Verified string
	Name     string
	Captcha  bool
}

func passkeyProof(p store.Principal) string {
	return cryptobox.Hash(strings.Join([]string{p.SessionHash, p.User.ID, p.User.PasswordHash, p.User.TOTPSecret, strings.ToLower(p.User.Username)}, "|"))
}
func (a *API) issuePasskey(w http.ResponseWriter, r *http.Request, state passkeyChallenge, options any) {
	id, err := a.Store.SavePasskeyChallenge(r.Context(), cryptobox.Hash(passkeyHost(r)), state.Session.Expires, state)
	if errors.Is(err, store.ErrConflict) {
		a.fail(w, r, 429, "rate_limited", "已有过多未完成的通行密钥请求，请两分钟后重试")
		return
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]any{"challenge_id": id, "publicKey": options})
}
func (a *API) consumePasskey(w http.ResponseWriter, r *http.Request, id, proof string) *passkeyChallenge {
	var state passkeyChallenge
	err := a.Store.ConsumePasskeyChallenge(r.Context(), id, cryptobox.Hash(passkeyHost(r)), &state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internal(w, r, err)
		return nil
	}
	if err != nil || proof != state.Verified || state.Session.Origin != a.passkeyOrigin() || !time.Now().Before(state.Session.Expires) {
		a.fail(w, r, 400, "invalid_challenge", "验证请求无效、已使用或过期，请重新开始")
		return nil
	}
	return &state
}
func (a *API) beginPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	if !a.passkeyOwner(w, r) {
		return
	}
	service := a.passkeyRequest(w, r)
	if service == nil {
		return
	}
	var req struct {
		passkeyVerification
		Name string `json:"name"`
	}
	if !a.decode(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || utf8.RuneCountInString(req.Name) > 80 || strings.IndexFunc(req.Name, unicode.IsControl) != -1 {
		a.fail(w, r, 400, "validation_failed", "请输入 1 至 80 字符的设备名称")
		return
	}
	if !a.verifyPasskeyOwner(w, r, req.passkeyVerification) {
		return
	}
	p := principal(r)
	keys, err := a.Store.Passkeys(r.Context(), p.User, a.passkeyOrigin())
	if err != nil {
		a.internal(w, r, err)
		return
	}
	if len(keys) >= 32 {
		a.fail(w, r, 409, "passkey_limit", "请先撤销不再使用的通行密钥")
		return
	}
	u := passkeyUser{User: p.User}
	for _, key := range keys {
		if key.Active {
			u.credentials = append(u.credentials, key.Credential)
		}
	}
	options, session, err := service.BeginRegistration(u, webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired), webauthn.WithExclusions(u.credentials.CredentialDescriptors()), webauthn.WithRegistrationOrigin(a.passkeyOrigin()))
	if err != nil {
		a.internal(w, r, err)
		return
	}
	a.issuePasskey(w, r, passkeyChallenge{Session: *session, Verified: passkeyProof(p), Name: req.Name}, options.Response)
}

type passkeyResponse struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
}

func (a *API) finishPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	if !a.passkeyOwner(w, r) {
		return
	}
	service := a.passkeyRequest(w, r)
	if service == nil {
		return
	}
	var req passkeyResponse
	if !a.decode(w, r, &req) {
		return
	}
	p := principal(r)
	state := a.consumePasskey(w, r, req.ChallengeID, passkeyProof(p))
	if state == nil {
		return
	}
	response, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil || response.Response.CollectedClientData.Origin != a.passkeyOrigin() {
		a.fail(w, r, 400, "invalid_passkey", "设备注册响应无效或来源不匹配")
		return
	}
	credential, err := service.CreateCredential(passkeyUser{User: p.User}, state.Session, response)
	if err != nil || !bytes.Equal(credential.ID, response.RawID) {
		a.fail(w, r, 400, "invalid_passkey", "无法验证通行密钥，请重新注册")
		return
	}
	item, err := a.Store.RegisterPasskey(r.Context(), p, state.Name, a.passkeyOrigin(), middleware.GetReqID(r.Context()), *credential)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 201, item)
}
func (a *API) revokePasskey(w http.ResponseWriter, r *http.Request) {
	if !a.passkeyOwner(w, r) {
		return
	}
	// Keep revocation available after an operator disables the login service.
	if r.Header.Get("Origin") != a.passkeyOrigin() {
		a.fail(w, r, 403, "forbidden", "请求来源不受信任")
		return
	}
	var req passkeyVerification
	if !a.decode(w, r, &req) || !a.verifyPasskeyOwner(w, r, req) {
		return
	}
	if err := a.Store.RevokePasskey(r.Context(), principal(r), chi.URLParam(r, "id"), middleware.GetReqID(r.Context())); err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]bool{"ok": true})
}

// A missing security setting means the default (off). Fail closed on storage
// or decryption errors and re-check the policy when the assertion arrives.
func (a *API) passkeyCaptcha(r *http.Request) (bool, error) {
	var policy struct {
		Enabled bool `json:"login_captcha"`
	}
	err := a.Store.Setting(r.Context(), "security", &policy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return policy.Enabled, err
}
func (a *API) beginPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	service := a.passkeyRequest(w, r)
	if service == nil {
		return
	}
	var req struct {
		CaptchaToken  string `json:"captcha_token"`
		CaptchaAnswer string `json:"captcha_answer"`
	}
	if !a.decode(w, r, &req) {
		return
	}
	captcha, err := a.passkeyCaptcha(r)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	if captcha && !a.consumeCaptcha(r, req.CaptchaToken, req.CaptchaAnswer) {
		a.fail(w, r, 400, "captcha_invalid", "验证码不正确或已过期，请刷新后重试")
		return
	}
	options, session, err := service.BeginDiscoverableLogin(webauthn.WithLoginOrigin(a.passkeyOrigin()))
	if err != nil {
		a.internal(w, r, err)
		return
	}
	a.issuePasskey(w, r, passkeyChallenge{Session: *session, Captcha: captcha}, options.Response)
}

func (a *API) finishPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	service := a.passkeyRequest(w, r)
	if service == nil {
		return
	}
	var req struct {
		passkeyResponse
		Code string `json:"code"`
	}
	if !a.decode(w, r, &req) {
		return
	}
	state := a.consumePasskey(w, r, req.ChallengeID, "")
	if state == nil {
		return
	}
	captcha, err := a.passkeyCaptcha(r)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	if captcha && !state.Captcha {
		a.fail(w, r, 400, "captcha_invalid", "登录策略已更新，请刷新后输入验证码")
		return
	}
	invalid := func() {
		a.fail(w, r, 401, "invalid_passkey", "无法验证通行密钥，请重试或使用本地密码登录")
	}
	response, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil || response.Response.CollectedClientData.Origin != a.passkeyOrigin() {
		invalid()
		return
	}
	var user store.User
	var selected store.Passkey
	lookup := func(rawID, handle []byte) (webauthn.User, error) {
		if len(handle) != 32 {
			return nil, store.ErrForbidden
		}
		u, e := a.Store.User(r.Context(), string(handle))
		if e != nil {
			return nil, e
		}
		if !passkeyLocal(u) {
			return nil, store.ErrForbidden
		}
		keys, e := a.Store.Passkeys(r.Context(), u, a.passkeyOrigin())
		if e != nil {
			return nil, e
		}
		for _, key := range keys {
			if key.Active && bytes.Equal(key.Credential.ID, rawID) {
				user, selected = u, key
				return passkeyUser{User: u, credentials: webauthn.Credentials{key.Credential}}, nil
			}
		}
		return nil, store.ErrForbidden
	}
	_, credential, err := service.ValidatePasskeyLogin(lookup, state.Session, response)
	if err != nil || credential.Authenticator.CloneWarning {
		invalid()
		return
	}
	key := passkeyLimitKey(r, user)
	if !a.passkeyAllowed(w, r, key) || !a.passkeyTOTP(w, r, user, req.Code, key, 401) {
		return
	}
	selected.Credential = *credential
	if err = a.Store.LoginSuccess(r.Context(), key); err != nil {
		a.internal(w, r, err)
		return
	}
	token, csrf, err := a.Store.CreatePasskeySession(r.Context(), user, selected, a.passkeyOrigin(), middleware.GetReqID(r.Context()), a.Config.SessionTTL)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "dnsmgr_session", Value: token, Path: "/", HttpOnly: true, Secure: a.Config.SecureCookies, SameSite: http.SameSiteLaxMode, MaxAge: int(a.Config.SessionTTL.Seconds())})
	send(w, 200, map[string]any{"user": user, "csrf_token": csrf})
}
