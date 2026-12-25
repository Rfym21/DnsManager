package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
)

// ErrInvalidRecordGrant indicates malformed or conflicting delegation settings.
var ErrInvalidRecordGrant = errors.New("invalid record delegation")

// RecordGrants loads the grant editor state for a restricted user.
func (s *Store) RecordGrants(ctx context.Context, userID, domainID string) (RecordGrantState, error) {
	u, err := s.User(ctx, userID)
	if err != nil {
		return RecordGrantState{}, err
	}
	if u.Role != "restricted" {
		return RecordGrantState{}, ErrForbidden
	}
	state, _, err := readRecordGrant(ctx, s.DB, userID, domainID)
	state.External = u.Federated()
	return state, err
}

// ReplaceRecordGrants atomically updates the filter, encodes the baseline for
// rollback safety and revokes any credentials attached to the old generation.
func (s *Store) ReplaceRecordGrants(ctx context.Context, p Principal, userID, domainID, revision string, rules []RecordGrantRule, restore bool, requestID string) (RecordGrantState, error) {
	var empty RecordGrantState
	if !p.Admin() || p.Token || userID == p.User.ID {
		return empty, ErrForbidden
	}
	release, err := s.LockResources(ctx, []string{"user-grants:" + userID})
	if err != nil {
		return empty, err
	}
	defer release()
	u, err := s.User(ctx, userID)
	if err != nil {
		return empty, err
	}
	if u.Role != "restricted" {
		return empty, ErrForbidden
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	state, zone, err := readRecordGrant(ctx, tx, userID, domainID)
	if err != nil {
		return empty, err
	}
	if revision != state.Revision {
		return empty, ErrConflict
	}
	if rules == nil || restore && (len(rules) > 0 || !state.Restricted) {
		return empty, ErrInvalidRecordGrant
	}
	rules, err = NormalizeRecordGrants(zone, rules)
	if err != nil {
		return empty, ErrInvalidRecordGrant
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM record_grants WHERE user_id=? AND domain_id=?", userID, domainID); err != nil {
		return empty, err
	}
	if !restore {
		generation, e := ID()
		if e != nil {
			return empty, e
		}
		raw, e := json.Marshal(rules)
		if e != nil {
			return empty, e
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO record_grants (user_id,domain_id,generation,rules_json) VALUES (?,?,?,?)", userID, domainID, generation, raw); err != nil {
			return empty, err
		}
	}
	// A new local delegate may start with no domain grant. Never confer a new
	// baseline on an externally managed user or silently widen an existing one.
	perms := state.Permissions
	if !u.Federated() && len(perms) == 0 && len(rules) > 0 {
		perms = []string{"dns:read"}
		if slices.ContainsFunc(rules, func(r RecordGrantRule) bool { return len(r.Actions) > 1 }) {
			perms = append(perms, "dns:write")
		}
	}
	raw, err := DomainGrantJSON(ctx, tx, userID, domainID, perms)
	if err != nil {
		return empty, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM domain_grants WHERE user_id=? AND domain_id=?", userID, domainID); err != nil {
		return empty, err
	}
	if len(perms) > 0 {
		if _, err = tx.ExecContext(ctx, "INSERT INTO domain_grants (user_id,domain_id,permissions) VALUES (?,?,?)", userID, domainID, raw); err != nil {
			return empty, err
		}
	}
	if err = RevokeGrantCredentials(ctx, tx, userID, domainID); err != nil {
		return empty, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=? AND domain_id=?", userID, domainID); err != nil {
		return empty, err
	}
	detail, _ := json.Marshal(map[string]any{"rule_count": len(rules), "restore_domain": restore})
	if _, err = tx.ExecContext(ctx, "INSERT INTO audit_events(actor_id,action,resource_type,resource_id,domain_id,request_id,detail,created_at) VALUES (?,'record_grants.replace','user',?,?,?,?,UTC_TIMESTAMP(6))", p.User.ID, userID, domainID, requestID, detail); err != nil {
		return empty, err
	}
	saved, _, err := readRecordGrant(ctx, tx, userID, domainID)
	if err != nil {
		return empty, err
	}
	saved.External = u.Federated()
	return saved, tx.Commit()
}
