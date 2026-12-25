package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/go-webauthn/webauthn/webauthn"
)

func init() {
	registerApplicationTable(1601, "passkeys", []string{"id", "user_id"}, map[string]string{"credential_ciphertext": "passkey"})
	registerApplicationTable(1602, "passkey_challenges", []string{"id"}, map[string]string{"state_ciphertext": "passkey-challenge"})
	registerApplicationTable(1603, "passkey_sessions", nil, nil)
}

// Passkey exposes only display metadata in the REST API. Neither the raw
// credential ID nor the attestation or signature counter belongs in a response.
type Passkey struct {
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	Active     bool                `json:"active"`
	CreatedAt  time.Time           `json:"created_at"`
	LastUsedAt *time.Time          `json:"last_used_at,omitempty"`
	Credential webauthn.Credential `json:"-"`
	revision   int64
}

type passkeyData struct {
	Origin          string
	PasswordVersion string
	Credential      webauthn.Credential
}

// Resetting the local password (including CLI recovery) invalidates prior
// registrations. Restoring the same plaintext produces a new bcrypt salt.
func (data passkeyData) validFor(user User) bool {
	return user.Enabled && !user.Federated() && data.PasswordVersion == cryptobox.Hash(user.PasswordHash)
}

// PasskeyActive verifies the submitting credential again before a worker
// can use a queued job. Its session may have expired in the meantime.
func (s *Store) PasskeyActive(ctx context.Context, user User, passkeyID string) (bool, error) {
	var enc string
	err := s.DB.QueryRowContext(ctx, "SELECT credential_ciphertext FROM passkeys WHERE id=? AND user_id=?", passkeyID, user.ID).Scan(&enc)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var data passkeyData
	if err = s.Decrypt("passkey:"+passkeyID+":"+user.ID, enc, &data); err != nil {
		return false, err
	}
	return data.validFor(user), nil
}

// Passkeys lists only this user's authenticators, including invalidated entries
// that can still be removed when login is disabled.
func (s *Store) Passkeys(ctx context.Context, user User, origin string) ([]Passkey, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT id,name,created_at,last_used_at,credential_ciphertext,revision FROM passkeys WHERE user_id=? ORDER BY created_at DESC,id", user.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Passkey{}
	for rows.Next() {
		var p Passkey
		var encrypted string
		if err = rows.Scan(&p.ID, &p.Name, &p.CreatedAt, &p.LastUsedAt, &encrypted, &p.revision); err != nil {
			return nil, err
		}
		var data passkeyData
		if err = s.Decrypt("passkey:"+p.ID+":"+user.ID, encrypted, &data); err != nil {
			return nil, err
		}
		p.Active = data.Origin == origin && data.validFor(user)
		if p.Active {
			p.Credential = data.Credential
		}
		list = append(list, p)
	}
	return list, rows.Err()
}

// SavePasskeyChallenge persists a short-lived ceremony across API replicas.
// Only the encrypted WebAuthn session and verification context are stored.
func (s *Store) SavePasskeyChallenge(ctx context.Context, peer string, expires time.Time, state any) (string, error) {
	id, err := ID()
	if err != nil {
		return "", err
	}
	enc, err := s.Encrypt("passkey-challenge:"+id, state)
	if err != nil {
		return "", err
	}
	if _, err = s.DB.ExecContext(ctx, "DELETE FROM passkey_challenges WHERE expires_at<=UTC_TIMESTAMP(6)"); err != nil {
		return "", err
	}
	var count int
	if err = s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM passkey_challenges WHERE peer_hash=?", peer).Scan(&count); err != nil {
		return "", err
	}
	if count >= 64 {
		return "", ErrConflict
	}
	_, err = s.DB.ExecContext(ctx, "INSERT INTO passkey_challenges(id,peer_hash,state_ciphertext,expires_at) VALUES(?,?,?,?)", id, peer, enc, expires.UTC())
	return id, err
}

// ConsumePasskeyChallenge claims a ceremony before validation. The conditional
// delete must succeed exactly once, even when two replicas read the same row.
func (s *Store) ConsumePasskeyChallenge(ctx context.Context, id, peer string, state any) error {
	var enc string
	if err := s.DB.QueryRowContext(ctx, "SELECT state_ciphertext FROM passkey_challenges WHERE id=? AND peer_hash=?", id, peer).Scan(&enc); err != nil {
		return err
	}
	result, err := s.DB.ExecContext(ctx, "DELETE FROM passkey_challenges WHERE id=? AND peer_hash=? AND expires_at>UTC_TIMESTAMP(6)", id, peer)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return sql.ErrNoRows
	}
	return s.Decrypt("passkey-challenge:"+id, enc, state)
}

// Lock the identity until commit so a concurrent disable, TOTP change or
// password reset cannot be followed by a stale registration or a new session.
func lockPasskeyUser(ctx context.Context, tx *database.Tx, user User, session string) error {
	current, err := scanUser(tx.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE id=? FOR UPDATE", user.ID))
	if err != nil {
		return err
	}
	if !current.Enabled || user.PasswordHash != current.PasswordHash || user.TOTPEnabled != current.TOTPEnabled || user.TOTPSecret != current.TOTPSecret || user.Role != current.Role || user.Username != current.Username {
		return ErrForbidden
	}
	if session != "" {
		var id string
		err = tx.QueryRowContext(ctx, "SELECT user_id FROM sessions WHERE token_hash=? AND user_id=? AND domain_id IS NULL AND expires_at>UTC_TIMESTAMP(6) FOR UPDATE", session, user.ID).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrForbidden
		}
	}
	return err
}

func passkeyAudit(ctx context.Context, tx *database.Tx, user User, action, id, requestID string) error {
	detail, err := json.Marshal(map[string]any{"method": "passkey", "totp": user.TOTPEnabled, "outcome": "succeeded"})
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO audit_events(actor_id,action,resource_type,resource_id,request_id,detail,created_at) VALUES(?,?,'passkey',?,?,?,UTC_TIMESTAMP(6))", user.ID, action, id, requestID, detail)
	return err
}

// RegisterPasskey binds a verified WebAuthn registration to the acting user.
func (s *Store) RegisterPasskey(ctx context.Context, p Principal, name, origin, requestID string, credential webauthn.Credential) (Passkey, error) {
	if p.Token || p.DomainID != "" || p.SessionHash == "" {
		return Passkey{}, ErrForbidden
	}
	id, err := ID()
	if err != nil {
		return Passkey{}, err
	}
	enc, err := s.Encrypt("passkey:"+id+":"+p.User.ID, passkeyData{origin, cryptobox.Hash(p.User.PasswordHash), credential})
	if err != nil {
		return Passkey{}, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Passkey{}, err
	}
	defer tx.Rollback()
	if err = lockPasskeyUser(ctx, tx, p.User, p.SessionHash); err != nil {
		return Passkey{}, err
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM passkeys WHERE user_id=?", p.User.ID).Scan(&count); err != nil {
		return Passkey{}, err
	}
	if count >= 32 {
		return Passkey{}, ErrConflict
	}
	key := Passkey{ID: id, Name: name, Active: true, CreatedAt: time.Now().UTC()}
	_, err = tx.ExecContext(ctx, "INSERT INTO passkeys(id,user_id,name,credential_hash,credential_ciphertext,created_at) VALUES(?,?,?,?,?,?)", id, p.User.ID, name, cryptobox.Hash(string(credential.ID)), enc, key.CreatedAt)
	if IsDuplicate(err) {
		return Passkey{}, ErrConflict
	}
	if err != nil {
		return Passkey{}, err
	}
	if err = passkeyAudit(ctx, tx, p.User, "passkey.register", id, requestID); err != nil {
		return Passkey{}, err
	}
	return key, tx.Commit()
}

// RevokePasskey also closes sessions opened with this credential, without
// invalidating another device or the local password recovery session.
func (s *Store) RevokePasskey(ctx context.Context, p Principal, id, requestID string) error {
	if p.Token || p.DomainID != "" || p.SessionHash == "" {
		return ErrForbidden
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = lockPasskeyUser(ctx, tx, p.User, p.SessionHash); err != nil {
		return err
	}
	var owned string
	if err = tx.QueryRowContext(ctx, "SELECT id FROM passkeys WHERE id=? AND user_id=? FOR UPDATE", id, p.User.ID).Scan(&owned); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=? AND token_hash IN (SELECT token_hash FROM passkey_sessions WHERE passkey_id=?)", p.User.ID, owned); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM passkeys WHERE id=? AND user_id=?", owned, p.User.ID); err != nil {
		return err
	}
	if err = passkeyAudit(ctx, tx, p.User, "passkey.revoke", owned, requestID); err != nil {
		return err
	}
	return tx.Commit()
}

// CreatePasskeySession commits counter advancement, session attribution and
// audit together. The revision guard rejects assertions racing a revocation or
// another successful login, including synced authenticators with zero counters.
func (s *Store) CreatePasskeySession(ctx context.Context, user User, key Passkey, origin, requestID string, ttl time.Duration) (string, string, error) {
	if !key.Active || key.Credential.Authenticator.CloneWarning {
		return "", "", ErrForbidden
	}
	enc, err := s.Encrypt("passkey:"+key.ID+":"+user.ID, passkeyData{origin, cryptobox.Hash(user.PasswordHash), key.Credential})
	if err != nil {
		return "", "", err
	}
	token, err := cryptobox.RandomHex(32)
	if err != nil {
		return "", "", err
	}
	csrf, err := cryptobox.RandomHex(32)
	if err != nil {
		return "", "", err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	if err = lockPasskeyUser(ctx, tx, user, ""); err != nil {
		return "", "", err
	}
	result, err := tx.ExecContext(ctx, "UPDATE passkeys SET credential_ciphertext=?,revision=revision+1,last_used_at=UTC_TIMESTAMP(6) WHERE id=? AND user_id=? AND revision=? AND credential_hash=?", enc, key.ID, user.ID, key.revision, cryptobox.Hash(string(key.Credential.ID)))
	if err != nil {
		return "", "", err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return "", "", err
	}
	if n != 1 {
		return "", "", ErrConflict
	}
	hash := cryptobox.Hash(token)
	if _, err = tx.ExecContext(ctx, "INSERT INTO sessions(token_hash,user_id,csrf_token,created_at,expires_at) VALUES(?,?,?,UTC_TIMESTAMP(6),?)", hash, user.ID, csrf, time.Now().UTC().Add(ttl)); err != nil {
		return "", "", err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO passkey_sessions(token_hash,passkey_id) VALUES(?,?)", hash, key.ID); err != nil {
		return "", "", err
	}
	if err = passkeyAudit(ctx, tx, user, "auth.login", key.ID, requestID); err != nil {
		return "", "", err
	}
	if err = tx.Commit(); err != nil {
		return "", "", err
	}
	return token, csrf, nil
}
