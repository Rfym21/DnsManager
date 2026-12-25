package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

func init() { registerApplicationTable(1301, "record_grants", []string{"user_id", "domain_id"}, nil) }

type revokeGrantHook func(context.Context, *database.Tx, string, string) error

var grantRevokeHooks []revokeGrantHook

func registerGrantRevoke(h revokeGrantHook) { grantRevokeHooks = append(grantRevokeHooks, h) }

// RevokeGrantCredentials invalidates dependent credentials in the transaction
// changing the grant. An empty domain ID denotes a user-wide change.
func RevokeGrantCredentials(ctx context.Context, tx *database.Tx, userID, domainID string) error {
	// Changing a baseline and adding it again must not revive a prior batch.
	if domainID == "" {
		generation, err := ID()
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE record_grants SET generation=? WHERE user_id=?", generation, userID); err != nil {
			return err
		}
	}
	for _, fn := range grantRevokeHooks {
		if err := fn(ctx, tx, userID, domainID); err != nil {
			return err
		}
	}
	return nil
}

// RecordGrantRule allows a set of actions on typed owners in exactly one zone.
type RecordGrantRule struct {
	Name    string   `json:"name"`
	Subtree bool     `json:"subtree"`
	Types   []string `json:"types"`
	Actions []string `json:"actions"`
}

// RecordGrantState carries the baseline domain permissions, plus any mandatory
// record filter. A restricted state with no rules explicitly denies all access.
type RecordGrantState struct {
	UserID      string            `json:"user_id"`
	DomainID    string            `json:"domain_id"`
	Permissions []string          `json:"permissions"`
	Restricted  bool              `json:"restricted"`
	External    bool              `json:"external"`
	Revision    string            `json:"revision"`
	Rules       []RecordGrantRule `json:"rules"`
}

var recordTypes = strings.Fields("A AAAA CNAME MX NS PTR ALIAS TXT SPF CAA SRV HTTPS SVCB SOA NAPTR DS DNSKEY TLSA SSHFP URI ANAME DNAME APP REDIRECT_URL FORWARD_URL")
var recordActions = []string{"read", "create", "update", "delete", "status"}

// NormalizeRecordGrants validates explicit, nonempty choices and DNS labels.
func NormalizeRecordGrants(zone string, rules []RecordGrantRule) ([]RecordGrantRule, error) {
	if len(rules) > 128 {
		return nil, errors.New("每个域名最多 128 条规则")
	}
	normalized := make([]RecordGrantRule, 0, len(rules))
	for _, r := range rules {
		name, err := dns.CanonicalRecordHost(r.Name, zone)
		if err != nil || (r.Subtree && strings.HasPrefix(name, "*.")) {
			return nil, errors.New("主机名无效，通配符记录只能精确匹配")
		}
		r.Name = name
		if len(r.Types) == 0 || len(r.Types) > len(recordTypes) || len(r.Actions) == 0 || len(r.Actions) > len(recordActions) {
			return nil, errors.New("请选择记录类型和动作")
		}
		r.Types = slices.Clone(r.Types)
		r.Actions = slices.Clone(r.Actions)
		for i, t := range r.Types {
			t = strings.ToUpper(t)
			if !slices.Contains(recordTypes, t) {
				return nil, errors.New("不支持的记录类型")
			}
			r.Types[i] = t
		}
		for _, a := range r.Actions {
			if !slices.Contains(recordActions, a) {
				return nil, errors.New("不支持的记录动作")
			}
		}
		if !slices.Contains(r.Actions, "read") {
			return nil, errors.New("记录操作需要同时授予读取权限")
		}
		slices.Sort(r.Types)
		r.Types = slices.Compact(r.Types)
		slices.Sort(r.Actions)
		r.Actions = slices.Compact(r.Actions)
		normalized = append(normalized, r)
	}
	return normalized, nil
}

// DomainGrantJSON encodes the baseline so pre-delegation binaries cannot read a
// restricted grant as whole-zone authority during rollback or rolling upgrades.
func DomainGrantJSON(ctx context.Context, tx *database.Tx, userID, domainID string, permissions []string) ([]byte, error) {
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM record_grants WHERE user_id=? AND domain_id=?", userID, domainID).Scan(&count); err != nil {
		return nil, err
	}
	if count > 0 {
		scoped := []string{}
		for _, p := range permissions {
			switch p {
			case "dns:read":
				scoped = append(scoped, "record:read")
			case "dns:write":
				scoped = append(scoped, "record:write")
			case "*":
				scoped = append(scoped, "record:read", "record:write")
			default:
				return nil, ErrForbidden
			}
		}
		permissions = scoped
	}
	return json.Marshal(permissions)
}

// BaselinePermissions translates the stored marker for authorized grant editors.
func BaselinePermissions(permissions []string) []string {
	out := slices.Clone(permissions)
	for i, p := range out {
		switch p {
		case "record:read":
			out[i] = "dns:read"
		case "record:write":
			out[i] = "dns:write"
		}
	}
	return out
}

type grantReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readRecordGrant(ctx context.Context, q grantReader, userID, domainID string) (RecordGrantState, string, error) {
	state := RecordGrantState{UserID: userID, DomainID: domainID, Permissions: []string{}, Rules: []RecordGrantRule{}}
	var zone string
	var permissions, rules []byte
	var generation sql.NullString
	err := q.QueryRowContext(ctx, `SELECT d.ascii_name,g.permissions,r.generation,r.rules_json FROM domains d
 LEFT JOIN domain_grants g ON g.domain_id=d.id AND g.user_id=?
 LEFT JOIN record_grants r ON r.domain_id=d.id AND r.user_id=? WHERE d.id=?`, userID, userID, domainID).Scan(&zone, &permissions, &generation, &rules)
	if err != nil {
		return state, zone, err
	}
	if len(permissions) > 0 {
		if err = json.Unmarshal(permissions, &state.Permissions); err != nil {
			return state, zone, err
		}
	}
	if state.Permissions == nil {
		state.Permissions = []string{}
	}
	state.Restricted = generation.Valid
	if state.Restricted {
		state.Permissions = BaselinePermissions(state.Permissions)
		if err = json.Unmarshal(rules, &state.Rules); err != nil {
			return state, zone, err
		}
		if state.Rules, err = NormalizeRecordGrants(zone, state.Rules); err != nil {
			return state, zone, err
		}
	}
	state.Revision = cryptobox.Hash(userID + ":" + domainID + ":" + generation.String + ":" + string(permissions))
	return state, zone, nil
}

// RecordAccess represents one effective snapshot of the principal's DNS rights.
// Refresh it before each mutation and after a potentially slow provider read.
type RecordAccess struct {
	Restricted  bool
	Revision    string
	zone        string
	rules       []RecordGrantRule
	read, write bool
}

// RecordAccess intersects domain authority, credential scopes and record rules.
func (s *Store) RecordAccess(ctx context.Context, p Principal, domainID string) (RecordAccess, error) {
	if p.DomainID != "" && p.DomainID != domainID {
		return RecordAccess{}, nil
	}
	a := RecordAccess{read: p.AllowsScope("dns:read"), write: p.AllowsScope("dns:write")}
	if p.User.Role == "admin" {
		return a, nil
	}
	state, zone, err := readRecordGrant(ctx, s.DB, p.User.ID, domainID)
	if errors.Is(err, sql.ErrNoRows) {
		return RecordAccess{}, nil
	}
	if err != nil {
		return RecordAccess{}, err
	}
	a.zone, a.Restricted, a.rules = zone, state.Restricted, state.Rules
	if state.Restricted {
		a.Revision = state.Revision
	}
	grants := state.Permissions
	all := slices.Contains(grants, "*")
	a.read = a.read && (all || slices.Contains(grants, "dns:read"))
	a.write = a.write && (all || slices.Contains(grants, "dns:write"))
	if a.Restricted && (p.DomainID != "" || !a.read) {
		return RecordAccess{}, nil
	}
	return a, nil
}

// Can checks for at least one effective record permission, never whole-zone access.
func (a RecordAccess) Can(scope string) bool {
	switch scope {
	case "dns:read":
		return a.read && (!a.Restricted || len(a.rules) > 0)
	case "dns:write":
		if !a.write {
			return false
		}
		if !a.Restricted {
			return true
		}
		for _, rule := range a.rules {
			if len(rule.Actions) > 1 {
				return true
			}
		}
	}
	return false
}

// Allows compares absolute normalized DNS labels. A literal wildcard record
// grants no authority over other owners, even if DNS would synthesize answers.
func (a RecordAccess) Allows(name, recordType, action string) bool {
	if !slices.Contains(recordActions, action) || (action == "read" && !a.read) || (action != "read" && !a.write) {
		return false
	}
	if !a.Restricted {
		return true
	}
	host, err := dns.CanonicalRecordHost(name, a.zone)
	if err != nil {
		return false
	}
	for _, rule := range a.rules {
		if host != rule.Name && (!rule.Subtree || !strings.HasSuffix(host, "."+rule.Name)) {
			continue
		}
		if slices.Contains(rule.Types, strings.ToUpper(recordType)) && slices.Contains(rule.Actions, action) {
			return true
		}
	}
	return false
}

// CanRecord authorizes one record action with the current stored grant.
func (s *Store) CanRecord(ctx context.Context, p Principal, domainID, name, recordType, action string) (bool, error) {
	a, err := s.RecordAccess(ctx, p, domainID)
	return a.Allows(name, recordType, action), err
}

// CanRecordBatch fences restricted batches and their logs to the exact grant
// generation used at submission. The provider also rechecks each actual owner.
func (s *Store) CanRecordBatch(ctx context.Context, p Principal, j Job, domainID, scope string) (bool, error) {
	if j.Kind != "record_batch" {
		return false, nil
	}
	a, err := s.RecordAccess(ctx, p, domainID)
	if err != nil || !a.Can(scope) {
		return false, err
	}
	if p.Admin() && scope == "dns:read" {
		return true, nil
	}
	if j.Submission != nil && j.Submission.Token {
		var active int
		if err = s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM api_tokens WHERE user_id=? AND token_hash=? AND expires_at>UTC_TIMESTAMP(6)", j.OwnerID, j.Submission.TokenHash).Scan(&active); err != nil || active != 1 {
			return false, err
		}
	}
	var payload struct {
		Revisions map[string]string `json:"record_grant_revisions"`
	}
	if json.Unmarshal(j.Payload, &payload) != nil {
		return false, nil
	}
	return payload.Revisions[domainID] == a.Revision && (!a.Restricted || j.OwnerID == p.User.ID), nil
}
