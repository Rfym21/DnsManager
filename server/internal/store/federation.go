package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/database"
)

func init() {
	registerApplicationTable(1501, "identity_sources", []string{"kind"}, map[string]string{"config_ciphertext": "identity-source"})
	registerApplicationTable(1502, "identity_bindings", nil, nil)
	registerApplicationTable(1503, "oidc_consumed", nil, nil)
}

// GroupMapping grants exactly one named external group access to one domain ID.
type GroupMapping struct {
	Group    string `json:"group"`
	DomainID string `json:"domain_id"`
	Write    bool   `json:"write"`
}

// IdentitySourceInput is encrypted at rest. An omitted secret preserves it only
// when the recipient, account and TLS trust roots are unchanged.
type IdentitySourceInput struct {
	Version   int64          `json:"version"`
	Enabled   bool           `json:"enabled"`
	Endpoint  string         `json:"endpoint"`
	Account   string         `json:"account"`
	Secret    string         `json:"secret,omitempty"`
	CAPEM     string         `json:"ca_pem,omitempty"`
	BaseDN    string         `json:"base_dn,omitempty"`
	Directory string         `json:"directory,omitempty"`
	Mappings  []GroupMapping `json:"mappings"`
}

// IdentityBindingInput pairs a new, unique console name with an upstream ID.
type IdentityBindingInput struct {
	Version  int64  `json:"version"`
	Username string `json:"username"`
	Subject  string `json:"subject"`
}

// IdentityBinding exposes no directory identifiers or authentication material.
type IdentityBinding struct {
	ID         string    `json:"id"`
	Username   string    `json:"username"`
	ValidUntil time.Time `json:"valid_until"`
}

// IdentitySourceView is the administrator's view, excluding credentials.
type IdentitySourceView struct {
	Kind      string            `json:"kind"`
	Version   int64             `json:"version"`
	Enabled   bool              `json:"enabled"`
	Endpoint  string            `json:"endpoint"`
	Account   string            `json:"account"`
	CAPEM     string            `json:"ca_pem,omitempty"`
	BaseDN    string            `json:"base_dn,omitempty"`
	Directory string            `json:"directory,omitempty"`
	Mappings  []GroupMapping    `json:"mappings"`
	Bindings  []IdentityBinding `json:"bindings"`
}

// IdentitySourceList includes only the configured providers.
type IdentitySourceList struct {
	Items    []IdentitySourceView `json:"items"`
	Callback string               `json:"callback"`
}

// FederationMethods advertises enabled methods without connection metadata.
type FederationMethods struct {
	OIDC    bool `json:"oidc"`
	LDAP    bool `json:"ldap"`
	Captcha bool `json:"captcha"`
}

// DirectoryLogin is consumed synchronously and never persisted.
type DirectoryLogin struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	CaptchaToken  string `json:"captcha_token,omitempty"`
	CaptchaAnswer string `json:"captcha_answer,omitempty"`
}

const externalHash = "!federated"

// Federated reports whether the user authenticates solely at an identity source.
func (u User) Federated() bool { return u.PasswordHash == externalHash }

// Called by User and UserByName on every credential / worker resolution. No
// directory calls on local login. A missing or stale binding fails closed.
func (s *Store) checkExternalIdentity(ctx context.Context, u *User) error {
	var count int
	err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM identity_bindings b JOIN identity_sources s ON b.kind=s.kind WHERE b.user_id=? AND s.enabled=TRUE AND b.valid_until>UTC_TIMESTAMP(6)", u.ID).Scan(&count)
	u.Enabled = u.Enabled && u.Role == "restricted" && count == 1 && err == nil
	return err
}

// IdentitySource returns private configuration for server-side use only.
func (s *Store) IdentitySource(ctx context.Context, kind string) (IdentitySourceInput, error) {
	var c IdentitySourceInput
	var encrypted string
	var enabled bool
	var version int64
	if err := s.DB.QueryRowContext(ctx, "SELECT config_ciphertext,enabled,version FROM identity_sources WHERE kind=?", kind).Scan(&encrypted, &enabled, &version); err != nil {
		return c, err
	}
	if err := s.Decrypt("identity-source:"+kind, encrypted, &c); err != nil {
		return c, err
	}
	if c.Version != version || c.Enabled != enabled {
		return c, ErrForbidden
	}
	return c, nil
}

// IdentitySourceView returns sanitized configuration and bound user names.
func (s *Store) IdentitySourceView(ctx context.Context, kind string) (IdentitySourceView, error) {
	c, err := s.IdentitySource(ctx, kind)
	if err != nil {
		return IdentitySourceView{}, err
	}
	view := IdentitySourceView{Kind: kind, Version: c.Version, Enabled: c.Enabled, Endpoint: c.Endpoint, Account: c.Account, CAPEM: c.CAPEM, BaseDN: c.BaseDN, Directory: c.Directory, Mappings: c.Mappings, Bindings: []IdentityBinding{}}
	rows, err := s.DB.QueryContext(ctx, "SELECT u.id,u.username,b.valid_until FROM identity_bindings b JOIN users u ON u.id=b.user_id WHERE b.kind=? ORDER BY u.username", kind)
	if err != nil {
		return view, err
	}
	defer rows.Close()
	for rows.Next() {
		var b IdentityBinding
		if err = rows.Scan(&b.ID, &b.Username, &b.ValidUntil); err != nil {
			return view, err
		}
		view.Bindings = append(view.Bindings, b)
	}
	return view, rows.Err()
}

func identityHash(kind, endpoint, subject string) string {
	return cryptobox.Hash(kind + "\x00" + endpoint + "\x00" + subject)
}

// SaveIdentitySource fences concurrent logins, revokes all credentials and
// invalidates in-flight callbacks before a new configuration can be used.
func (s *Store) SaveIdentitySource(ctx context.Context, kind string, c IdentitySourceInput) error {
	release, err := s.LockResources(ctx, []string{"identity-source:" + kind})
	if err != nil {
		return err
	}
	defer release()
	old, err := s.IdentitySource(ctx, kind)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if old.Version != c.Version {
		return ErrConflict
	}
	if c.Secret == "" {
		if old.Secret == "" || old.Endpoint != c.Endpoint || old.Account != c.Account || old.CAPEM != c.CAPEM {
			return ErrConflict
		}
		c.Secret = old.Secret
	}
	existing, err := s.IdentitySourceView(ctx, kind)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if len(existing.Bindings) > 0 && (old.Endpoint != c.Endpoint || old.Directory != c.Directory || old.BaseDN != c.BaseDN || old.Account != c.Account) {
		return ErrConflict
	}
	locks := []string{}
	for _, u := range existing.Bindings {
		locks = append(locks, "user-grants:"+u.ID)
	}
	unlock, err := s.LockResources(ctx, locks)
	if err != nil {
		return err
	}
	defer unlock()
	c.Version++
	encrypted, err := s.Encrypt("identity-source:"+kind, c)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if old.Version == 0 {
		_, err = tx.ExecContext(ctx, "INSERT INTO identity_sources (kind,config_ciphertext,enabled,version) VALUES (?,?,?,?)", kind, encrypted, c.Enabled, c.Version)
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE identity_sources SET config_ciphertext=?,enabled=?,version=? WHERE kind=?", encrypted, c.Enabled, c.Version, kind)
	}
	if err != nil {
		return err
	}
	for _, u := range existing.Bindings {
		if err = clearExternalAccess(ctx, tx, u.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BindIdentity never links an existing local account, including one with a
// matching e-mail or username. Permissions start empty until verification.
func (s *Store) BindIdentity(ctx context.Context, kind string, b IdentityBindingInput) (string, error) {
	id, err := ID()
	if err != nil {
		return "", err
	}
	release, err := s.LockResources(ctx, []string{"identity-source:" + kind, "user-grants:" + id})
	if err != nil {
		return "", err
	}
	defer release()
	c, err := s.IdentitySource(ctx, kind)
	if err != nil {
		return "", err
	}
	if b.Version != c.Version {
		return "", ErrConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE LOWER(username)=LOWER(?)", b.Username).Scan(&n); err != nil {
		return "", err
	}
	if n != 0 {
		return "", ErrConflict
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO users(id,username,password_hash,role,enabled,preferences,created_at,updated_at) VALUES (?,?,?,'restricted',TRUE,'{}',UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))", id, b.Username, externalHash); err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO identity_bindings(user_id,kind,subject_hash,valid_until,verified_at) VALUES (?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))", id, kind, identityHash(kind, c.Endpoint, b.Subject))
	}
	if IsDuplicate(err) {
		return "", ErrConflict
	}
	if err != nil {
		return "", err
	}
	return id, tx.Commit()
}

// UnbindIdentity removes the dedicated external account and all its access.
func (s *Store) UnbindIdentity(ctx context.Context, kind, id string) error {
	release, err := s.LockResources(ctx, []string{"identity-source:" + kind, "user-grants:" + id})
	if err != nil {
		return err
	}
	defer release()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var bound string
	if err = tx.QueryRowContext(ctx, "SELECT user_id FROM identity_bindings WHERE kind=? AND user_id=? FOR UPDATE", kind, id).Scan(&bound); err != nil {
		return err
	}
	if err = clearExternalAccess(ctx, tx, id); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "DELETE FROM users WHERE id=? AND password_hash=?", id, externalHash)
	if err != nil {
		return err
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return ErrConflict
	}
	return tx.Commit()
}

func clearExternalAccess(ctx context.Context, tx *database.Tx, id string) error {
	for _, q := range []string{
		"UPDATE identity_bindings SET valid_until=UTC_TIMESTAMP(6) WHERE user_id=?",
		"DELETE FROM sessions WHERE user_id=?",
		"DELETE FROM api_tokens WHERE user_id=?",
		"DELETE FROM login_tickets WHERE issuer_id=?",
		"DELETE FROM domain_grants WHERE user_id=?",
		// Prevent a later login from reviving work submitted before revocation.
		"UPDATE jobs SET cancel_requested=TRUE,updated_at=UTC_TIMESTAMP(6) WHERE owner_id=? AND state IN ('queued','retry','running')",
	} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	return RevokeGrantCredentials(ctx, tx, id, "")
}

// ExternalProof is created only after validating a signed ID token or querying
// the directory over TLS. Disabled directory entries can only remove access.
type ExternalProof struct {
	Kind, Subject         string
	Version               int64
	VerifiedAt, ExpiresAt time.Time
	Groups                []string
}

// FederatedSession replaces grants and credentials together. No session is
// created when an authenticated subject has no remaining mapped group.
func (s *Store) FederatedSession(ctx context.Context, p ExternalProof) (User, string, string, error) {
	var u User
	release, err := s.LockResources(ctx, []string{"identity-source:" + p.Kind})
	if err != nil {
		return u, "", "", err
	}
	defer release()
	c, err := s.IdentitySource(ctx, p.Kind)
	if err != nil {
		return u, "", "", err
	}
	if !c.Enabled || c.Version != p.Version || p.Subject == "" {
		return u, "", "", ErrForbidden
	}
	var id string
	var verifiedAt time.Time
	err = s.DB.QueryRowContext(ctx, "SELECT user_id,verified_at FROM identity_bindings WHERE kind=? AND subject_hash=?", p.Kind, identityHash(p.Kind, c.Endpoint, p.Subject)).Scan(&id, &verifiedAt)
	if err != nil {
		return u, "", "", err
	}
	if p.VerifiedAt.Before(verifiedAt) {
		return u, "", "", ErrForbidden
	}
	unlock, err := s.LockResources(ctx, []string{"user-grants:" + id})
	if err != nil {
		return u, "", "", err
	}
	defer unlock()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return u, "", "", err
	}
	defer tx.Rollback()
	u, err = scanUser(tx.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE id=? FOR UPDATE", id))
	if err != nil {
		return u, "", "", err
	}
	if !u.Federated() || u.Role != "restricted" || !u.Enabled {
		return u, "", "", ErrForbidden
	}
	if err = clearExternalAccess(ctx, tx, id); err != nil {
		return u, "", "", err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE identity_bindings SET verified_at=? WHERE user_id=?", p.VerifiedAt, id); err != nil {
		return u, "", "", err
	}
	grants := map[string]bool{}
	for _, m := range c.Mappings {
		if slices.Contains(p.Groups, m.Group) {
			grants[m.DomainID] = grants[m.DomainID] || m.Write
		}
	}
	if len(grants) == 0 || !p.ExpiresAt.After(time.Now()) {
		if err = tx.Commit(); err != nil {
			return u, "", "", err
		}
		return u, "", "", ErrForbidden
	}
	for domain, write := range grants {
		permissions := []string{"dns:read"}
		if write {
			permissions = append(permissions, "dns:write")
		}
		raw, e := DomainGrantJSON(ctx, tx, id, domain, permissions)
		if e != nil {
			return u, "", "", e
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO domain_grants(user_id,domain_id,permissions) VALUES (?,?,?)", id, domain, raw); err != nil {
			return u, "", "", err
		}
	}
	token, err := cryptobox.RandomHex(32)
	if err != nil {
		return u, "", "", err
	}
	csrf, err := cryptobox.RandomHex(32)
	if err != nil {
		return u, "", "", err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE identity_bindings SET valid_until=? WHERE user_id=?", p.ExpiresAt, id); err != nil {
		return u, "", "", err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO sessions(token_hash,user_id,csrf_token,created_at,expires_at) VALUES(?,?,?,UTC_TIMESTAMP(6),?)", cryptobox.Hash(token), id, csrf, p.ExpiresAt); err != nil {
		return u, "", "", err
	}
	return u, token, csrf, tx.Commit()
}
