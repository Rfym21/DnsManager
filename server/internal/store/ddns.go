package store

import (
	"context"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/database"
)

func init() {
	registerApplicationTable(1401, "ddns_tokens", []string{"id"}, nil)
	registerGrantRevoke(revokeDDNSGrants)
}

// DDNSToken identifies a single existing provider record. The digest never
// leaves the persistence layer and is not a session or API credential.
type DDNSToken struct {
	ID               string     `json:"id"`
	Label            string     `json:"label"`
	UserID           string     `json:"user_id"`
	DomainID         string     `json:"domain_id"`
	AccountID        string     `json:"account_id"`
	Provider         string     `json:"provider"`
	ProviderDomainID string     `json:"-"`
	RecordID         string     `json:"record_id"`
	Hostname         string     `json:"hostname"`
	Type             string     `json:"type"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
}

const ddnsColumns = "id,label,user_id,domain_id,account_id,provider,provider_domain_id,record_id,hostname,record_type,created_at,expires_at,last_used_at,revoked_at"

func scanDDNS(row interface{ Scan(...any) error }) (DDNSToken, error) {
	var d DDNSToken
	err := row.Scan(&d.ID, &d.Label, &d.UserID, &d.DomainID, &d.AccountID, &d.Provider, &d.ProviderDomainID, &d.RecordID, &d.Hostname, &d.Type, &d.CreatedAt, &d.ExpiresAt, &d.LastUsedAt, &d.RevokedAt)
	return d, err
}

// DDNSTokens returns metadata only. The caller filters by current record grants.
func (s *Store) DDNSTokens(ctx context.Context, p Principal, domainID string) ([]DDNSToken, error) {
	query := "SELECT " + ddnsColumns + " FROM ddns_tokens WHERE domain_id=?"
	args := []any{domainID}
	if !p.Admin() {
		query += " AND user_id=?"
		args = append(args, p.User.ID)
	}
	rows, err := s.DB.QueryContext(ctx, query+" ORDER BY created_at DESC,id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []DDNSToken{}
	for rows.Next() {
		d, err := scanDDNS(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, d)
	}
	return list, rows.Err()
}

// DDNSDevice finds a management target in the given domain.
func (s *Store) DDNSDevice(ctx context.Context, domainID, id string) (DDNSToken, error) {
	return scanDDNS(s.DB.QueryRowContext(ctx, "SELECT "+ddnsColumns+" FROM ddns_tokens WHERE domain_id=? AND id=?", domainID, id))
}

const activeDDNS = "revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6)"

// ActiveDDNS resolves a live credential. Call again after taking the account
// and issuer locks to fence out rotation and grant changes.
func (s *Store) ActiveDDNS(ctx context.Context, secret string) (DDNSToken, error) {
	return scanDDNS(s.DB.QueryRowContext(ctx, "SELECT "+ddnsColumns+" FROM ddns_tokens WHERE token_hash=? AND "+activeDDNS, cryptobox.Hash(secret)))
}

// IssueDDNS creates a device or rotates one without extending its lifetime.
// The caller holds the account and grant locks, and verified the record.
func (s *Store) IssueDDNS(ctx context.Context, d DDNSToken) (DDNSToken, string, error) {
	raw, err := cryptobox.RandomHex(32)
	if err != nil {
		return d, "", err
	}
	secret := "ddns_" + raw
	digest := cryptobox.Hash(secret)
	if d.ID == "" {
		d.ID, err = ID()
		if err != nil {
			return d, "", err
		}
		d.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
		_, err = s.DB.ExecContext(ctx, `INSERT INTO ddns_tokens
   (id,label,user_id,domain_id,account_id,provider,provider_domain_id,record_id,hostname,record_type,created_at,expires_at,token_hash)
   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, d.ID, d.Label, d.UserID, d.DomainID, d.AccountID, d.Provider, d.ProviderDomainID, d.RecordID, d.Hostname, d.Type, d.CreatedAt, d.ExpiresAt, digest)
	} else {
		result, e := s.DB.ExecContext(ctx, "UPDATE ddns_tokens SET token_hash=?,last_used_at=NULL WHERE id=? AND user_id=? AND "+activeDDNS, digest, d.ID, d.UserID)
		if e != nil {
			return d, "", e
		}
		if n, e := result.RowsAffected(); e != nil || n != 1 {
			return d, "", ErrConflict
		}
		d.LastUsedAt = nil
	}
	if err != nil {
		return d, "", err
	}
	return d, secret, nil
}

// RevokeDDNS permanently invalidates a credential. Revocation remains available
// while device updates are disabled and when the provider is unreachable.
func (s *Store) RevokeDDNS(ctx context.Context, id string) error {
	_, err := s.DB.ExecContext(ctx, "UPDATE ddns_tokens SET revoked_at=UTC_TIMESTAMP(6) WHERE id=? AND revoked_at IS NULL", id)
	return err
}

// Called in the same transaction as a grant change. Re-granting the original
// scope must not resurrect a previously issued device credential.
func revokeDDNSGrants(ctx context.Context, tx *database.Tx, userID, domainID string) error {
	query := "UPDATE ddns_tokens SET revoked_at=UTC_TIMESTAMP(6) WHERE user_id=? AND revoked_at IS NULL"
	args := []any{userID}
	if domainID != "" {
		query += " AND domain_id=?"
		args = append(args, domainID)
	}
	_, err := tx.ExecContext(ctx, query, args...)
	return err
}

// ConsumeDDNS counts requests in a shared per-device one-minute window.
// The update is conditional so replicas cannot overspend the allowance.
func (s *Store) ConsumeDDNS(ctx context.Context, id, secret string) (bool, error) {
	result, err := s.DB.ExecContext(ctx, `UPDATE ddns_tokens SET
 requests=CASE WHEN window_end IS NULL OR window_end<=UTC_TIMESTAMP(6) THEN 1 ELSE requests+1 END,
 window_end=CASE WHEN window_end IS NULL OR window_end<=UTC_TIMESTAMP(6) THEN DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 1 MINUTE) ELSE window_end END,
 last_used_at=UTC_TIMESTAMP(6) WHERE id=? AND token_hash=? AND (window_end IS NULL OR window_end<=UTC_TIMESTAMP(6) OR requests<10) AND `+activeDDNS, id, cryptobox.Hash(secret))
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}
