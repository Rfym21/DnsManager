package httpapi

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
)

func (a *API) ldapLogin(w http.ResponseWriter, r *http.Request) {
	c, ok := a.loginSource(w, r, "ldap")
	if !ok {
		return
	}
	var login store.DirectoryLogin
	if !a.decode(w, r, &login) {
		return
	}
	login.Username = strings.TrimSpace(login.Username)
	if !validSourceText(login.Username, 255) || login.Password == "" || len(login.Password) > 4096 {
		a.fail(w, r, 400, "validation_failed", "请填写目录用户名和密码")
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	key := cryptobox.Hash("ldap|" + strings.ToLower(login.Username) + "|" + host)
	limited, err := a.Store.LoginLimited(r.Context(), key)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	if limited {
		a.fail(w, r, 429, "rate_limited", "登录失败次数过多，请 15 分钟后重试")
		return
	}
	if a.loginCaptchaEnabled(r) && !a.consumeCaptcha(r, login.CaptchaToken, login.CaptchaAnswer) {
		a.fail(w, r, 400, "captcha_invalid", "验证码错误或已过期")
		return
	}
	proof, err := directoryProof(r.Context(), c, login)
	if err != nil || !a.acceptFederated(w, r, proof) {
		if e := a.Store.LoginFailure(r.Context(), key); e != nil {
			a.internal(w, r, e)
			return
		}
		a.fail(w, r, 401, "invalid_credentials", "目录登录失败，请检查账户、组权限或联系管理员")
		return
	}
	_ = a.Store.LoginSuccess(r.Context(), key)
}

// directoryProof performs a minimal read-only search, a user bind, then
// rechecks the same object as the service account. A DN rename or replacement
// during the bind cannot silently switch the authenticated identity.
func directoryProof(parent context.Context, c store.IdentitySourceInput, login store.DirectoryLogin) (store.ExternalProof, error) {
	proof := store.ExternalProof{Kind: "ldap", Version: c.Version, VerifiedAt: time.Now().UTC()}
	ctx, cancel := context.WithTimeout(parent, providerTimeout)
	defer cancel()
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "ldaps" || login.Password == "" || c.Secret == "" {
		return proof, store.ErrForbidden
	}
	cfg, err := externalTLS(c.CAPEM)
	if err != nil {
		return proof, err
	}
	cfg.ServerName = u.Hostname()
	port := u.Port()
	if port == "" {
		port = "636"
	}
	dialer := tls.Dialer{Config: cfg}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return proof, err
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	if err = raw.SetDeadline(deadline); err != nil {
		return proof, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	conn := ldap.NewConn(raw, true)
	conn.SetTimeout(time.Until(deadline))
	conn.Start()
	defer conn.Close()

	find := func() (*ldap.Entry, error) {
		if err := conn.Bind(c.Account, c.Secret); err != nil {
			return nil, err
		}
		attr := "uid"
		attrs := []string{"entryUUID", "memberOf", "pwdAccountLockedTime", "nsAccountLock"}
		if c.Directory == "ad" {
			attr = "sAMAccountName"
			attrs = []string{"objectGUID", "memberOf", "userAccountControl"}
		}
		filter := "(" + attr + "=" + ldap.EscapeFilter(login.Username) + ")"
		result, err := conn.Search(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 5, false, filter, attrs, nil))
		if err != nil || len(result.Entries) != 1 || len(result.Referrals) != 0 {
			return nil, store.ErrForbidden
		}
		entry := result.Entries[0]
		candidate, err := ldap.ParseDN(entry.DN)
		if err != nil || len(candidate.RDNs) == 0 {
			return nil, store.ErrForbidden
		}
		service, err := ldap.ParseDN(c.Account)
		if err != nil || candidate.EqualFold(service) {
			return nil, store.ErrForbidden
		}
		return entry, nil
	}
	first, err := find()
	if err != nil {
		return proof, err
	}
	subject, active := directorySubject(first, c.Directory)
	if subject == "" {
		return proof, store.ErrForbidden
	}
	proof.Subject = subject
	// A disabled entry is trusted only to revoke credentials, never to create
	// a session. The service read may detect it before the user bind fails.
	if !active {
		return proof, nil
	}
	if err = conn.Bind(first.DN, login.Password); err != nil {
		return proof, err
	}
	current, err := find()
	if err != nil {
		return proof, err
	}
	next, active := directorySubject(current, c.Directory)
	if next != subject || first.DN != current.DN || !active {
		return proof, nil
	}
	proof.Groups = current.GetEqualFoldAttributeValues("memberOf")
	return proof, nil
}

func directorySubject(entry *ldap.Entry, directory string) (string, bool) {
	var id uuid.UUID
	var active bool
	switch directory {
	case "openldap":
		values := entry.GetEqualFoldAttributeValues("entryUUID")
		if len(values) != 1 {
			return "", false
		}
		parsed, err := uuid.Parse(values[0])
		if err != nil {
			return "", false
		}
		id = parsed
		locked := entry.GetEqualFoldAttributeValue("nsAccountLock")
		active = (locked == "" || strings.EqualFold(locked, "false")) && entry.GetEqualFoldAttributeValue("pwdAccountLockedTime") == ""
	case "ad":
		values := entry.GetEqualFoldRawAttributeValues("objectGUID")
		if len(values) != 1 || len(values[0]) != 16 {
			return "", false
		}
		raw := values[0]
		// Active Directory's first three GUID fields are little-endian.
		id = uuid.UUID{raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6]}
		copy(id[8:], raw[8:])
		flags, err := strconv.ParseUint(entry.GetEqualFoldAttributeValue("userAccountControl"), 10, 32)
		active = err == nil && flags&2 == 0
	}
	if id == uuid.Nil {
		return "", false
	}
	return id.String(), active
}
