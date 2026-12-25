package automation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/notifications"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

// SnapshotAlert is a single baseline divergence, spanning repeated captures.
type SnapshotAlert struct {
	ID           string `json:"id"`
	Key          string `json:"key"`
	Name         string `json:"name"`
	Type         string `json:"type"`
	Line         string `json:"line"`
	Status       string `json:"status"`
	Source       string `json:"source"`
	PublicStatus string `json:"public_status"`
	SnapshotID   string `json:"snapshot_id"`
	BaselineID   string `json:"baseline_id"`
	OpenedAt     string `json:"opened_at"`
	ClosedAt     string `json:"closed_at"`
	IgnoreUntil  string `json:"ignore_until"`
	Notified     bool   `json:"notified"`
}

type historyGroup struct{ Name, Type, Line string }

// HistoryAlerts lists open events first and returns no record values.
func HistoryAlerts(ctx context.Context, s *store.Store, domainID string) ([]SnapshotAlert, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,group_key,group_ciphertext,status,public_status,snapshot_id,baseline_id,opened_at,closed_at,ignore_until,notified FROM zone_history_alerts WHERE domain_id=? ORDER BY CASE WHEN status='open' THEN 0 ELSE 1 END,opened_at DESC,id DESC LIMIT 100`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []SnapshotAlert{}
	for rows.Next() {
		a := SnapshotAlert{Source: "unknown"}
		var enc string
		var group historyGroup
		var opened time.Time
		var closed, until *time.Time
		if err = rows.Scan(&a.ID, &a.Key, &enc, &a.Status, &a.PublicStatus, &a.SnapshotID, &a.BaselineID, &opened, &closed, &until, &a.Notified); err != nil {
			return nil, err
		}
		if err = s.Decrypt("zone-alert:"+a.ID, enc, &group); err != nil {
			return nil, err
		}
		a.Name, a.Type, a.Line = group.Name, group.Type, group.Line
		a.OpenedAt = opened.UTC().Format(time.RFC3339Nano)
		if closed != nil {
			a.ClosedAt = closed.UTC().Format(time.RFC3339Nano)
		}
		if until != nil && until.After(time.Now()) {
			a.IgnoreUntil = until.UTC().Format(time.RFC3339Nano)
		}
		result = append(result, a)
	}
	return result, rows.Err()
}

type historyOpen struct {
	id          string
	opened      time.Time
	ignoreUntil *time.Time
	notified    bool
	public      string
}

type historyReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func openHistory(ctx context.Context, reader historyReader, id string, lock bool) (map[string]historyOpen, error) {
	query := `SELECT id,group_key,opened_at,ignore_until,notified,public_status FROM zone_history_alerts WHERE domain_id=? AND status='open'`
	if lock {
		query += " FOR UPDATE"
	}
	rows, err := reader.QueryContext(ctx, query, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	active := map[string]historyOpen{}
	for rows.Next() {
		var a historyOpen
		var key string
		if err = rows.Scan(&a.id, &key, &a.opened, &a.ignoreUntil, &a.notified, &a.public); err != nil {
			return nil, err
		}
		active[key] = a
	}
	return active, rows.Err()
}

func (p HistoryPolicy) notifying(now time.Time, ignored *time.Time) bool {
	return p.Notify && (p.MuteUntil == nil || !p.MuteUntil.After(now)) && (ignored == nil || !ignored.After(now))
}

// Lock and check again at publication, after provider and resolver I/O. A
// reclaimed lease, cancellation or changed policy cannot publish an event.
func historyFence(ctx context.Context, tx *database.Tx, j store.Job, p HistoryPolicy) error {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id FROM jobs WHERE id=? AND state='running' AND lease_owner=? AND fencing_token=? AND lease_until>UTC_TIMESTAMP(6) AND cancel_requested=FALSE FOR UPDATE`, j.ID, j.LeaseOwner, j.FencingToken).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrLeaseLost
	}
	if err != nil {
		return err
	}
	err = tx.QueryRowContext(ctx, `SELECT domain_id FROM zone_history_policies WHERE domain_id=? AND account_id=? AND version=? AND baseline_id=? FOR UPDATE`, p.DomainID, p.AccountID, p.Version, p.BaselineID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrConflict
	}
	return err
}

func (r *Runner) historyFailure(ctx context.Context, j store.Job, p HistoryPolicy, message string, capacity bool) error {
	if _, _, _, err := r.historyAuthority(ctx, j); err != nil {
		return err
	}
	tx, err := r.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = historyFence(ctx, tx, j, p); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE zone_history_policies SET last_error=? WHERE domain_id=?", message, p.DomainID)
	if err != nil {
		return err
	}
	if capacity && p.LastError != message && p.notifying(time.Now(), nil) {
		event := notifications.Message{Event: "dns_snapshot_capacity", ResourceID: p.DomainID, Title: "DNS 快照容量告警", Body: message}
		if err = r.Store.QueueBusinessEventTx(ctx, tx, "history:capacity:"+j.ID, event); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return errors.New(message)
}

func (r *Runner) recordHistory(ctx context.Context, j store.Job, p HistoryPolicy, snap zoneplan.Snapshot, resolver historyResolver) error {
	if snap.Status != "complete" || snap.RecordCount == 0 || snap.DomainID != p.DomainID || snap.AccountID != p.AccountID || snap.Source == "cluster" {
		return store.ErrConflict
	}
	var changes []historyChange
	if p.BaselineID != "" {
		baseline, err := zoneplan.Load(ctx, r.Store, p.DomainID, p.BaselineID)
		if err != nil {
			return err
		}
		if baseline.Generation >= snap.Generation {
			return store.ErrConflict
		}
		changes, err = historyChanges(ctx, r.Store, baseline, snap, true)
		if err != nil {
			return err
		}
		if p.DoH && len(changes) > 0 {
			opened, err := openHistory(ctx, r.Store.DB, p.DomainID, false)
			if err != nil {
				return err
			}
			// Keep resolver failures independent of provider evidence and limit time
			// under the account lease. Unprobed groups remain explicitly unchecked.
			probes, cancel := context.WithTimeout(ctx, 12*time.Second)
			for offset := range changes {
				if offset >= 50 || probes.Err() != nil {
					break
				}
				i := (offset + int(snap.Generation%int64(len(changes)))*50) % len(changes)
				g := changes[i].group
				age := time.Duration(0)
				if a, ok := opened[g.Key]; ok {
					age = time.Since(a.opened)
				} else if seen := changes[i].check.FirstSeen; seen > 0 {
					age = time.Since(time.Unix(seen, 0))
				}
				if snap.Provider == "cloudflare" && historyProxied(g) {
					changes[i].check.Public = "expected"
					continue
				}
				changes[i].check.Public = resolver.observe(probes, g, age)
			}
			cancel()
		}
	}
	if _, _, _, err := r.historyAuthority(ctx, j); err != nil {
		return err
	}
	usage, err := zoneplan.Usage(ctx, r.Store)
	if err != nil {
		return err
	}
	warning := ""
	if usage >= zoneplan.BudgetBytes*9/10 {
		warning = "快照密文已使用超过 90% 的预算，请核对备份与保留策略"
	}
	tx, err := r.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = historyFence(ctx, tx, j, p); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE zone_history_policies SET last_generation=?,last_error=? WHERE domain_id=? AND last_generation<? AND NOT EXISTS(SELECT 1 FROM zone_snapshots z WHERE z.domain_id=? AND z.account_id=? AND z.status='complete' AND z.source<>'cluster' AND z.generation>?)`, snap.Generation, warning, p.DomainID, snap.Generation, p.DomainID, p.AccountID, snap.Generation)
	if err != nil {
		return err
	}
	if n, e := res.RowsAffected(); e != nil || n != 1 {
		return store.ErrConflict
	}
	if warning != "" && p.LastError != warning && p.notifying(time.Now(), nil) {
		event := notifications.Message{Event: "dns_snapshot_capacity", ResourceID: p.DomainID, Title: "DNS 快照容量预警", Body: warning}
		if err = r.Store.QueueBusinessEventTx(ctx, tx, "history:capacity:"+j.ID, event); err != nil {
			return err
		}
	}
	if p.BaselineID != "" {
		if err = r.publishHistoryChanges(ctx, tx, p, snap, changes); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *Runner) publishHistoryChanges(ctx context.Context, tx *database.Tx, p HistoryPolicy, snap zoneplan.Snapshot, changes []historyChange) error {
	active, err := openHistory(ctx, tx, p.DomainID, true)
	if err != nil {
		return err
	}
	checks := make(map[string]historyCheck)
	now := time.Now().UTC()
	opened, recovered := 0, 0
	for _, c := range changes {
		g := c.group
		// Unknown, unchecked groups are the default. A sparse receipt keeps a
		// persistent large outage from adding a full group map every interval.
		if c.check.Source == "known" || c.check.Public != "unchecked" {
			checks[g.Key] = c.check
		}
		existing, found := active[g.Key]
		delete(active, g.Key)
		notify := p.notifying(now, existing.ignoreUntil) && c.check.Source == "unknown" && !existing.notified
		if found {
			if existing.public != c.check.Public || notify {
				_, err = tx.ExecContext(ctx, `UPDATE zone_history_alerts SET notified=?,public_status=? WHERE id=?`, existing.notified || notify, c.check.Public, existing.id)
				if err != nil {
					return err
				}
			}
		} else if c.check.Source == "unknown" {
			id, err := store.ID()
			if err != nil {
				return err
			}
			enc, err := r.Store.Encrypt("zone-alert:"+id, historyGroup{g.Name, g.Type, g.Line})
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO zone_history_alerts(id,domain_id,group_key,group_ciphertext,snapshot_id,baseline_id,status,public_status,opened_at,notified) VALUES(?,?,?,?,?,?,'open',?,?,?)`, id, p.DomainID, g.Key, enc, snap.ID, p.BaselineID, c.check.Public, now, notify)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO zone_snapshot_refs(snapshot_id,ref_type,ref_id) VALUES(?,'history_open',?)`, snap.ID, id)
			if err != nil {
				return err
			}
		}
		if notify {
			opened++
		}
	}
	for _, a := range active {
		if _, err = tx.ExecContext(ctx, `UPDATE zone_history_alerts SET status='recovered',closed_at=? WHERE id=? AND status='open'`, now, a.id); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM zone_snapshot_refs WHERE ref_type='history_open' AND ref_id=?`, a.id); err != nil {
			return err
		}
		if a.notified && p.notifying(now, a.ignoreUntil) {
			recovered++
		}
	}
	// Keep the timestamp boundary even when all groups match the baseline.
	enc, err := r.Store.Encrypt("zone-checks:"+snap.ID, checks)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO zone_history_checks(snapshot_id,baseline_id,checks_ciphertext) VALUES(?,?,?)`, snap.ID, p.BaselineID, enc); err != nil {
		return err
	}
	// One atomic, redacted summary per domain/capture/transition. The event key
	// and notified flags protect against retries independently of outbox delivery.
	for _, event := range []struct {
		kind, title string
		count       int
	}{
		{"dns_snapshot_changed", "发现待确认的 DNS 配置变更", opened},
		{"dns_snapshot_recovered", "DNS 配置已恢复至基线", recovered},
	} {
		if event.count == 0 {
			continue
		}
		payload := notifications.Message{Event: event.kind, ResourceID: p.DomainID, Title: event.title, Body: fmt.Sprintf("涉及 %d 组记录，请在快照历史中核对。", event.count), Data: map[string]any{"snapshot_id": snap.ID, "baseline_id": p.BaselineID, "count": event.count}}
		if err = r.Store.QueueBusinessEventTx(ctx, tx, event.kind+":"+snap.ID, payload); err != nil {
			return err
		}
	}
	return nil
}

// Recheck the current subscription at delivery as a queued retry may outlive
// a maintenance window, a baseline, or the entire monitored domain.
func (r *Runner) historyNotificationCurrent(ctx context.Context, m notifications.Message) (handled, current bool, err error) {
	switch m.Event {
	case "dns_snapshot_changed", "dns_snapshot_recovered", "dns_snapshot_capacity":
	default:
		return false, false, nil
	}
	var baseline, lastError string
	err = r.Store.DB.QueryRowContext(ctx, `SELECT baseline_id,last_error FROM zone_history_policies WHERE domain_id=? AND notify_enabled=TRUE AND (mute_until IS NULL OR mute_until<=UTC_TIMESTAMP(6))`, m.ResourceID).Scan(&baseline, &lastError)
	if errors.Is(err, sql.ErrNoRows) {
		return true, false, nil
	}
	if err != nil {
		return true, false, err
	}
	if m.Event == "dns_snapshot_capacity" {
		return true, lastError == m.Body, nil
	}
	if baseline == "" || baseline != m.Data["baseline_id"] {
		return true, false, nil
	}
	if m.Event == "dns_snapshot_changed" {
		var eligible int
		err = r.Store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM zone_history_alerts WHERE domain_id=? AND baseline_id=? AND status='open' AND notified=TRUE AND (ignore_until IS NULL OR ignore_until<=UTC_TIMESTAMP(6))`, m.ResourceID, baseline).Scan(&eligible)
		return true, eligible > 0, err
	}
	return true, true, nil
}
