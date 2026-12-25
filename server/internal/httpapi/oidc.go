package httpapi

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"golang.org/x/oauth2"
)

const oidcCookie = "__Host-dnsmgr_oidc"
const oidcLife = 5 * time.Minute

type oidcChallenge struct {
	State, Nonce, Verifier string
	Version                int64
	Started                time.Time
}

type oidcClient struct {
	ctx      context.Context
	provider *oidc.Provider
	oauth2.Config
}

// Redirects and off-origin discovery endpoints could send a client secret or
// an authorization code to a different recipient than the configured issuer.
type issuerTransport struct {
	*http.Transport
	host string
}

func (t issuerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != t.host || r.URL.User != nil || r.URL.Scheme != "https" {
		return nil, store.ErrForbidden
	}
	response, err := t.Transport.RoundTrip(r)
	if err == nil {
		response.Body = http.MaxBytesReader(nil, response.Body, 1<<20)
	}
	return response, err
}

func (a *API) discoverOIDC(ctx context.Context, c store.IdentitySourceInput) (*oidcClient, error) {
	issuer, err := url.Parse(c.Endpoint)
	if err != nil {
		return nil, err
	}
	cfg, err := externalTLS(c.CAPEM)
	if err != nil {
		return nil, err
	}
	transport := issuerTransport{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}, host: issuer.Host}
	client := &http.Client{Transport: transport, Timeout: providerTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx = oidc.ClientContext(ctx, client)
	provider, err := oidc.NewProvider(ctx, c.Endpoint)
	if err != nil {
		return nil, err
	}
	endpoint := provider.Endpoint()
	for _, location := range []string{endpoint.AuthURL, endpoint.TokenURL} {
		parsed, err := url.Parse(location)
		if err != nil || parsed.Scheme != "https" || parsed.Host != issuer.Host || parsed.Fragment != "" || parsed.User != nil {
			return nil, store.ErrForbidden
		}
	}
	return &oidcClient{ctx: ctx, provider: provider, Config: oauth2.Config{
		ClientID: c.Account, ClientSecret: c.Secret, Endpoint: endpoint, RedirectURL: a.callbackURL(), Scopes: []string{oidc.ScopeOpenID, "groups"},
	}}, nil
}

func (a *API) startOIDC(w http.ResponseWriter, r *http.Request) {
	c, ok := a.loginSource(w, r, "oidc")
	if !ok || !a.decode(w, r, &struct{}{}) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), providerTimeout)
	defer cancel()
	client, err := a.discoverOIDC(ctx, c)
	if err != nil {
		a.fail(w, r, 503, "source_unavailable", "无法连接 OIDC 身份源")
		return
	}
	ch := oidcChallenge{Started: time.Now().UTC(), Version: c.Version, Verifier: oauth2.GenerateVerifier()}
	ch.State, err = cryptobox.RandomHex(32)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	ch.Nonce, err = cryptobox.RandomHex(32)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	encrypted, err := a.Store.Encrypt("oidc:challenge", ch)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: encrypted, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: int(oidcLife.Seconds())})
	send(w, 200, map[string]string{"url": client.AuthCodeURL(ch.State, oidc.Nonce(ch.Nonce), oauth2.S256ChallengeOption(ch.Verifier))})
}

func (a *API) consumeOIDC(r *http.Request, params url.Values) (oidcChallenge, bool) {
	var ch oidcChallenge
	cookie, err := r.Cookie(oidcCookie)
	if err != nil || a.Store.Decrypt("oidc:challenge", cookie.Value, &ch) != nil || ch.State == "" || ch.Started.After(time.Now()) || time.Since(ch.Started) >= oidcLife {
		return ch, false
	}
	if len(params["state"]) != 1 || !equalSecret(ch.State, params.Get("state")) {
		return ch, false
	}
	// Only a valid encrypted browser cookie can allocate a replay marker. This
	// persists across API replicas and deliberately precedes the token exchange.
	if _, err = a.Store.DB.ExecContext(r.Context(), "DELETE FROM oidc_consumed WHERE expires_at<=UTC_TIMESTAMP(6)"); err != nil {
		return ch, false
	}
	result, err := a.Store.DB.ExecContext(r.Context(), "INSERT IGNORE INTO oidc_consumed(state_hash,expires_at) VALUES (?,?)", cryptobox.Hash(ch.State), ch.Started.Add(oidcLife+time.Minute))
	if err != nil {
		return ch, false
	}
	n, err := result.RowsAffected()
	return ch, err == nil && n == 1
}

func (a *API) finishOIDC(w http.ResponseWriter, r *http.Request) {
	// Keep the authorization code and state out of access/error loggers.
	rawQuery := r.URL.RawQuery
	r.URL.RawQuery = ""
	r.RequestURI = r.URL.Path
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	redirect := "/login?federation=failed"
	defer func() { http.Redirect(w, r, redirect, http.StatusSeeOther) }()
	if !a.Config.SecureCookies || len(rawQuery) > 16384 {
		return
	}
	params, err := url.ParseQuery(rawQuery)
	if err != nil {
		return
	}
	ch, ok := a.consumeOIDC(r, params)
	if !ok {
		return
	}
	c, err := a.Store.IdentitySource(r.Context(), "oidc")
	if err != nil || !c.Enabled || ch.Version != c.Version {
		return
	}
	code := params.Get("code")
	if len(params["code"]) != 1 || code == "" || len(code) > 8192 || params.Has("error") || params.Has("iss") && (len(params["iss"]) != 1 || params.Get("iss") != c.Endpoint) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), providerTimeout)
	defer cancel()
	client, err := a.discoverOIDC(ctx, c)
	if err != nil {
		return
	}
	tokens, err := client.Exchange(client.ctx, code, oauth2.VerifierOption(ch.Verifier))
	if err != nil {
		return
	}
	raw, ok := tokens.Extra("id_token").(string)
	if !ok {
		return
	}
	token, err := client.provider.Verifier(&oidc.Config{ClientID: c.Account}).Verify(client.ctx, raw)
	if err != nil || !equalSecret(ch.Nonce, token.Nonce) || !validSourceText(token.Subject, 255) || token.Issuer != c.Endpoint || token.IssuedAt.Before(ch.Started.Add(-time.Minute)) || token.IssuedAt.After(time.Now().Add(time.Minute)) {
		return
	}
	var claims struct {
		Groups []string `json:"groups"`
		Party  string   `json:"azp"`
	}
	if token.Claims(&claims) != nil || len(token.Audience) > 1 && claims.Party == "" || claims.Party != "" && claims.Party != c.Account {
		return
	}
	if token.AccessTokenHash != "" && token.VerifyAccessToken(tokens.AccessToken) != nil {
		return
	}
	if a.acceptFederated(w, r, store.ExternalProof{Kind: "oidc", Subject: token.Subject, Version: c.Version, VerifiedAt: ch.Started, ExpiresAt: token.Expiry, Groups: claims.Groups}) {
		redirect = "/"
	}
}
