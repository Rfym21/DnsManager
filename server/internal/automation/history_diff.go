package automation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

// SnapshotDiff is a redacted historical change. A public DNS observation never
// changes the provider-side classification or determines who made a change.
type SnapshotDiff struct {
	Key          string   `json:"key"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Line         string   `json:"line"`
	Change       string   `json:"change"`
	Before       []string `json:"before"`
	After        []string `json:"after"`
	Source       string   `json:"source"`
	PublicStatus string   `json:"public_status"`
}

type historyCheck struct {
	Source    string `json:"source"`
	Public    string `json:"public"`
	Digest    string `json:"digest,omitempty"`
	FirstSeen int64  `json:"first_seen,omitempty"`
}

type historyChange struct {
	group zoneplan.DiffGroup
	check historyCheck
}

// HistoryDiff only reads local evidence. It does not perform any DNS queries.
func HistoryDiff(ctx context.Context, s *store.Store, from, to zoneplan.Snapshot) ([]SnapshotDiff, error) {
	changes, err := historyChanges(ctx, s, from, to, false)
	if err != nil {
		return nil, err
	}
	items := make([]SnapshotDiff, 0, len(changes))
	for _, c := range changes {
		g := c.group
		change := "modified"
		if len(g.Source) == 0 {
			change = "added"
		} else if len(g.Target) == 0 {
			change = "removed"
		}
		items = append(items, SnapshotDiff{Key: g.Key, Name: g.Name, Type: g.Type, Line: g.Line, Change: change, Before: historyDisplay(g.Source, from.Provider), After: historyDisplay(g.Target, to.Provider), Source: c.check.Source, PublicStatus: c.check.Public})
	}
	return items, nil
}

func historyDisplay(records []dns.Record, provider string) []string {
	values := []string{}
	for _, rr := range records {
		flags := fmt.Sprintf("TTL %d", rr.TTL)
		if !rr.Enabled {
			flags += " · 已停用"
		}
		if rr.Proxied || provider == "cloudflare" && rr.Line == "1" {
			flags += " · 已代理"
		}
		if rr.Weight != nil {
			flags += " · 权重 " + strconv.Itoa(*rr.Weight)
		}
		all := rr.Values
		if len(all) == 0 {
			all = []string{rr.Value}
		}
		for _, value := range all {
			// Keep unknown provider-specific payloads, URL credentials, verification
			// tokens, remarks and record metadata out of responses and job output.
			switch strings.ToUpper(rr.Type) {
			case "A", "AAAA", "CNAME", "NS", "PTR", "SOA", "SRV":
			case "MX":
				if rr.Priority != nil {
					value = strconv.Itoa(*rr.Priority) + " " + value
				}
			default:
				value = "[已脱敏]"
			}
			values = append(values, value+" · "+flags)
		}
	}
	slices.Sort(values)
	return values
}

func historyChanges(ctx context.Context, s *store.Store, from, to zoneplan.Snapshot, capturing bool) ([]historyChange, error) {
	if from.DomainID != to.DomainID || from.AccountID != to.AccountID || from.Source == "cluster" || to.Source == "cluster" || from.Status != "complete" || to.Status != "complete" {
		return nil, store.ErrForbidden
	}
	groups, err := zoneplan.CompareHistory(from, to)
	if err != nil {
		return nil, err
	}
	// For a baseline-to-capture view, reuse the source classification at capture
	// time even after ordinary job/audit retention has removed its input evidence.
	var enc string
	var saved map[string]historyCheck
	err = s.DB.QueryRowContext(ctx, "SELECT checks_ciphertext FROM zone_history_checks WHERE snapshot_id=? AND baseline_id=?", to.ID, from.ID).Scan(&enc)
	if err == nil {
		if err = s.Decrypt("zone-checks:"+to.ID, enc, &saved); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var evidence historyEvidence
	var prior map[string]historyCheck
	if saved == nil && from.Generation < to.Generation && from.CompletedAt != nil {
		since := *from.CompletedAt
		if capturing {
			// Do not attribute a later external change to an earlier, already
			// superseded write merely because the values happen to be equal.
			var id, receipt string
			var previous time.Time
			err = s.DB.QueryRowContext(ctx, `SELECT z.id,z.completed_at,c.checks_ciphertext FROM zone_history_policies p JOIN zone_snapshots z ON z.domain_id=p.domain_id AND z.generation=p.last_generation JOIN zone_history_checks c ON c.snapshot_id=z.id AND c.baseline_id=p.baseline_id WHERE p.domain_id=? AND p.baseline_id=? AND z.generation>?`, to.DomainID, from.ID, from.Generation).Scan(&id, &previous, &receipt)
			if err == nil {
				if err = s.Decrypt("zone-checks:"+id, receipt, &prior); err != nil {
					return nil, err
				}
				since = previous
			} else if !errors.Is(err, sql.ErrNoRows) {
				return nil, err
			}
		}
		evidence, err = readHistoryEvidence(ctx, s, to.DomainID, since, to.CreatedAt)
		if err != nil {
			return nil, err
		}
	}
	changes := []historyChange{}
	for _, g := range groups {
		if g.Kind == "same" {
			continue
		}
		check, ok := saved[g.Key]
		if !ok {
			check = historyCheck{Source: "unknown", Public: "unchecked"}
			previous := prior[g.Key]
			known := evidence.matches(g)
			var digest string
			if previous.Source == "known" {
				digest = historyDigest(g.Target)
				known = known || previous.Digest == digest
			}
			if !known && evidence.plans[g.Key] {
				known, err = KnownDNSChange(ctx, s, to.DomainID, g.Key, g.Target, evidence.since, to.CreatedAt)
				if err != nil {
					return nil, err
				}
			}
			if known {
				check.Source = "known"
				if capturing {
					if digest == "" {
						digest = historyDigest(g.Target)
					}
					check.Digest = digest
					check.FirstSeen = to.CreatedAt.Unix()
					if previous.Digest == digest && previous.FirstSeen > 0 {
						check.FirstSeen = previous.FirstSeen
					}
				}
			}
		}
		changes = append(changes, historyChange{group: g, check: check})
	}
	return changes, nil
}

func historyDigest(rows []dns.Record) string {
	raw, _ := json.Marshal(rows)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

type historyEvidence struct {
	versions map[string]string
	plans    map[string]bool
	since    time.Time
}

func readHistoryEvidence(ctx context.Context, s *store.Store, domain string, since, until time.Time) (historyEvidence, error) {
	evidence := historyEvidence{versions: map[string]string{}, plans: map[string]bool{}, since: since}
	rows, err := s.DB.QueryContext(ctx, `SELECT resource_id,action,detail FROM audit_events WHERE domain_id=? AND resource_type='record' AND action IN ('record.create','record.update','record.delete') AND created_at>=? AND created_at<=? ORDER BY id`, domain, since, until)
	if err != nil {
		return evidence, err
	}
	for rows.Next() {
		var id, action string
		var raw []byte
		if err = rows.Scan(&id, &action, &raw); err != nil {
			rows.Close()
			return evidence, err
		}
		var v struct {
			Version string `json:"version"`
			Deleted bool   `json:"deleted"`
		}
		if json.Unmarshal(raw, &v) != nil {
			delete(evidence.versions, id)
			continue
		}
		if action == "record.delete" && v.Deleted {
			evidence.versions[id] = "deleted"
		} else {
			evidence.versions[id] = v.Version
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return evidence, err
	}
	// Find candidates once for the whole zone. A timestamp or group key alone
	// never proves origin. KnownDNSChange checks the encrypted confirmed result.
	rows, err = s.DB.QueryContext(ctx, `SELECT DISTINCT i.group_key FROM dns_plan_items i JOIN dns_plans p ON p.id=i.plan_id WHERE p.target_domain_id=? AND i.state='success' AND i.updated_at>=? AND i.updated_at<=?`, domain, since, until)
	if err != nil {
		return evidence, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		if err = rows.Scan(&key); err != nil {
			return evidence, err
		}
		evidence.plans[key] = true
	}
	return evidence, rows.Err()
}

func (e historyEvidence) matches(g zoneplan.DiffGroup) bool {
	if len(e.versions) == 0 {
		return false
	}
	before := map[string]string{}
	for _, rr := range g.Source {
		if rr.ID == "" {
			return false
		}
		before[rr.ID] = dns.RecordVersion(rr)
	}
	matched := false
	for _, rr := range g.Target {
		if rr.ID == "" {
			return false
		}
		current := dns.RecordVersion(rr)
		if before[rr.ID] != current {
			if e.versions[rr.ID] != current {
				return false
			}
			matched = true
		}
		delete(before, rr.ID)
	}
	for id := range before {
		if e.versions[id] != "deleted" {
			return false
		}
		matched = true
	}
	return matched
}
