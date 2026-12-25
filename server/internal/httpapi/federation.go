package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
)

const externalTTL = 15 * time.Minute
const providerTimeout = 8 * time.Second
const callbackPath = "/api/v1/auth/login/oidc/callback"

func init() {
	registerFeatureRoutes(func(a *API, r chi.Router) {
		r.Get("/identity-sources", a.identitySources)
		r.Put("/identity-sources/{kind}", a.saveIdentitySource)
		r.Post("/identity-sources/{kind}/bindings", a.bindIdentity)
		r.Delete("/identity-sources/{kind}/bindings/{id}", a.unbindIdentity)
	})
	registerLoginRoutes(func(a *API, r chi.Router) {
		r.Get("/auth/login/federation", a.federatedMethods)
		r.Post("/auth/login/ldap", a.ldapLogin)
		r.Post("/auth/login/oidc", a.startOIDC)
		r.Get("/auth/login/oidc/callback", a.finishOIDC)
	})
}

func (a *API) sourceAdmin(w http.ResponseWriter, r *http.Request) bool {
	p := principal(r)
	if !p.Admin() || p.Token || p.DomainID != "" || p.User.Federated() {
		a.fail(w, r, 403, "forbidden", "仅本地管理员会话可管理身份源")
		return false
	}
	if k := chi.URLParam(r, "kind"); k != "" && k != "oidc" && k != "ldap" {
		a.fail(w, r, 400, "validation_failed", "身份源类型无效")
		return false
	}
	return true
}

func (a *API) callbackURL() string { return strings.TrimSuffix(a.Config.PublicURL, "/") + callbackPath }

func (a *API) identitySources(w http.ResponseWriter, r *http.Request) {
	if !a.sourceAdmin(w, r) {
		return
	}
	result := store.IdentitySourceList{Items: []store.IdentitySourceView{}, Callback: a.callbackURL()}
	for _, kind := range []string{"oidc", "ldap"} {
		item, err := a.Store.IdentitySourceView(r.Context(), kind)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			a.internal(w, r, err)
			return
		}
		result.Items = append(result.Items, item)
	}
	send(w, 200, result)
}

func externalTLS(value string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if value == "" {
		return cfg, nil
	}
	if len(value) > 64*1024 || strings.TrimSpace(value) == "" || strings.Contains(value, "PRIVATE KEY") {
		return nil, store.ErrForbidden
	}
	roots := x509.NewCertPool()
	data := []byte(strings.TrimSpace(value))
	for len(data) > 0 {
		if !strings.HasPrefix(string(data), "-----BEGIN CERTIFICATE-----") {
			return nil, store.ErrForbidden
		}
		block, next := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, store.ErrForbidden
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		roots.AddCert(cert)
		data = []byte(strings.TrimSpace(string(next)))
	}
	cfg.RootCAs = roots
	return cfg, nil
}

func validSourceText(value string, limit int) bool {
	return len(value) > 0 && len(value) <= limit && value == strings.TrimSpace(value) && !strings.ContainsAny(value, "\x00\r\n\t")
}

func (a *API) validSource(ctx context.Context, kind string, c store.IdentitySourceInput) bool {
	if c.Enabled && !a.Config.SecureCookies || !validSourceText(c.Endpoint, 1024) || !validSourceText(c.Account, 1024) || len(c.Secret) > 4096 || c.Version == 0 && c.Secret == "" || len(c.Mappings) > 256 {
		return false
	}
	if _, err := externalTLS(c.CAPEM); err != nil {
		return false
	}
	endpoint, err := url.Parse(c.Endpoint)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || strings.ContainsAny(c.Endpoint, "?#\\") {
		return false
	}
	if kind == "oidc" {
		if endpoint.Scheme != "https" || c.BaseDN != "" || c.Directory != "" {
			return false
		}
	} else {
		if endpoint.Scheme != "ldaps" || endpoint.Path != "" || !validSourceText(c.BaseDN, 1024) || (c.Directory != "openldap" && c.Directory != "ad") {
			return false
		}
		if _, err = ldap.ParseDN(c.Account); err != nil {
			return false
		}
		if _, err = ldap.ParseDN(c.BaseDN); err != nil {
			return false
		}
	}
	seen := map[[2]string]bool{}
	for _, m := range c.Mappings {
		key := [2]string{m.Group, m.DomainID}
		if !validSourceText(m.Group, 1024) || len(m.DomainID) != 32 || seen[key] {
			return false
		}
		seen[key] = true
		// An old mapping to a deleted domain must never prevent shutdown.
		if c.Enabled {
			d, err := a.Store.Domain(ctx, m.DomainID)
			if err != nil || d.ID != m.DomainID {
				return false
			}
		}
	}
	return true
}

func (a *API) saveIdentitySource(w http.ResponseWriter, r *http.Request) {
	if !a.sourceAdmin(w, r) {
		return
	}
	var c store.IdentitySourceInput
	if !a.decode(w, r, &c) {
		return
	}
	kind := chi.URLParam(r, "kind")
	if !a.validSource(r.Context(), kind, c) {
		a.fail(w, r, 400, "validation_failed", "请检查 HTTPS 站点、身份源地址、凭据、CA 证书和组映射")
		return
	}
	if c.Mappings == nil {
		c.Mappings = []store.GroupMapping{}
	}
	err := a.Store.SaveIdentitySource(r.Context(), kind, c)
	if errors.Is(err, store.ErrConflict) {
		a.fail(w, r, 409, "conflict", "请刷新后重试。变更身份源或账户需先解除绑定，变更连接信息需重新填写密钥")
		return
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]bool{"ok": true})
}

func (a *API) bindIdentity(w http.ResponseWriter, r *http.Request) {
	if !a.sourceAdmin(w, r) {
		return
	}
	var b store.IdentityBindingInput
	if !a.decode(w, r, &b) {
		return
	}
	kind := chi.URLParam(r, "kind")
	b.Username = strings.TrimSpace(b.Username)
	if kind == "ldap" {
		id, err := uuid.Parse(b.Subject)
		if err != nil || id == uuid.Nil {
			a.fail(w, r, 400, "validation_failed", "请填写有效的目录对象 UUID")
			return
		}
		b.Subject = id.String()
	}
	if !validUsername(b.Username) || !validSourceText(b.Username, 128) || !validSourceText(b.Subject, 255) {
		a.fail(w, r, 400, "validation_failed", "请填写独立用户名与稳定主体标识")
		return
	}
	id, err := a.Store.BindIdentity(r.Context(), kind, b)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 201, map[string]string{"id": id})
}

func (a *API) unbindIdentity(w http.ResponseWriter, r *http.Request) {
	if !a.sourceAdmin(w, r) {
		return
	}
	id := chi.URLParam(r, "id")
	if len(id) != 32 || strings.ToLower(id) != id {
		a.fail(w, r, 400, "validation_failed", "绑定无效")
		return
	}
	if err := a.Store.UnbindIdentity(r.Context(), chi.URLParam(r, "kind"), id); err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]bool{"ok": true})
}

func (a *API) federatedMethods(w http.ResponseWriter, r *http.Request) {
	methods := store.FederationMethods{}
	if a.Config.SecureCookies {
		oidc, err := a.Store.IdentitySource(r.Context(), "oidc")
		methods.OIDC = err == nil && oidc.Enabled
		directory, err := a.Store.IdentitySource(r.Context(), "ldap")
		methods.LDAP = err == nil && directory.Enabled
		methods.Captcha = methods.LDAP && a.loginCaptchaEnabled(r)
	}
	send(w, 200, methods)
}

func (a *API) loginSource(w http.ResponseWriter, r *http.Request, kind string) (store.IdentitySourceInput, bool) {
	if r.Header.Get("Origin") == "" || !a.sameOrigin(r) {
		a.fail(w, r, 403, "forbidden", "请求来源不受信任")
		return store.IdentitySourceInput{}, false
	}
	c, err := a.Store.IdentitySource(r.Context(), kind)
	if err != nil || !c.Enabled || !a.Config.SecureCookies {
		a.fail(w, r, 503, "source_disabled", "身份源暂不可用，请联系管理员")
		return c, false
	}
	return c, true
}

func (a *API) acceptFederated(w http.ResponseWriter, r *http.Request, p store.ExternalProof) bool {
	now := time.Now()
	limit := now.Add(min(a.Config.SessionTTL, externalTTL))
	if p.ExpiresAt.IsZero() || limit.Before(p.ExpiresAt) {
		p.ExpiresAt = limit
	}
	u, token, csrf, err := a.Store.FederatedSession(r.Context(), p)
	if err != nil {
		return false
	}
	remote, _, _ := net.SplitHostPort(r.RemoteAddr)
	if err = a.Store.Audit(r.Context(), u.ID, "auth.login", "user", u.ID, "", middleware.GetReqID(r.Context()), map[string]any{"outcome": "succeeded", "method": p.Kind, "remote_ip": remote}); err != nil {
		a.Store.DB.ExecContext(r.Context(), "DELETE FROM sessions WHERE token_hash=?", cryptobox.Hash(token))
		return false
	}
	http.SetCookie(w, &http.Cookie{Name: "dnsmgr_session", Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: max(1, int(time.Until(p.ExpiresAt).Seconds()))})
	if p.Kind == "ldap" {
		send(w, 200, map[string]any{"user": u, "csrf_token": csrf})
	}
	return true
}

// Token creation must not race source shutdown or a second login. Revalidate
// this exact session while holding the same grant lock as FederatedSession.
func (a *API) externalTokenDeadline(ctx context.Context, p store.Principal) (time.Time, func(), error) {
	release, err := a.Store.LockResources(ctx, []string{"user-grants:" + p.User.ID})
	if err != nil {
		return time.Time{}, nil, err
	}
	var deadline time.Time
	err = a.Store.DB.QueryRowContext(ctx,
		"SELECT b.valid_until FROM identity_bindings b JOIN sessions s ON b.user_id=s.user_id JOIN identity_sources src ON b.kind=src.kind "+
			"WHERE b.user_id=? AND s.token_hash=? AND b.valid_until>UTC_TIMESTAMP(6) AND s.expires_at>UTC_TIMESTAMP(6) AND src.enabled=TRUE", p.User.ID, p.SessionHash).Scan(&deadline)
	if err != nil {
		release()
		if errors.Is(err, sql.ErrNoRows) {
			err = store.ErrForbidden
		}
		return time.Time{}, nil, err
	}
	return deadline, release, nil
}
